package authority

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/store"
)

type rrsetSigKey struct {
	owner string // canonical lowercased FQDN (e.g. "*.apps.example.com.")
	rtype uint16
}

type nsec3Entry struct {
	hashLabel string // uppercase base32hex hash label
	owner     string // "<hashLabel>.<zone>"
	rr        *dns.NSEC3
	rrsig     *dns.RRSIG
}

// precomputedDNSSEC stores all pre-signed RRSIGs and NSEC/NSEC3 denial-of-existence
// chains on the immutable zoneRuntime so DO=1 authoritative queries perform ZERO ECDSA crypto.
type precomputedDNSSEC struct {
	mode        string // "nsec" or "nsec3"
	keyTagSig   string // canonical active key tags fingerprint for safe incremental reuse
	rrsigs      map[rrsetSigKey]*dns.RRSIG
	nsecRecords map[string]*dns.NSEC
	nsecRRSIGs  map[string]*dns.RRSIG

	nsec3Param  *dns.NSEC3PARAM
	nsec3Salt   string
	nsec3Iter   uint16
	nsec3Chain  []nsec3Entry
	nsec3ByHash map[string]int

	earliestExp time.Time
	sigValidity time.Duration
	signedCount int // number of ECDSA signings executed when producing this snapshot
}

// answerRRsetRef records which canonical owner/rrtype produced an answer RRset
// (so wildcard answers can clone the pre-signed wildcard RRSIG with zero crypto).
type answerRRsetRef struct {
	canonicalOwner string
	responseOwner  string
	rtype          uint16
	isWildcard     bool
}

func encodeBase64(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}

func loadDNSSECKey(zoneName string, sk store.DNSSECKey) (loadedDNSSECKey, error) {
	block, _ := pem.Decode([]byte(sk.PrivatePEM))
	if block == nil {
		return loadedDNSSECKey{}, errors.New("invalid EC private key PEM")
	}
	priv, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return loadedDNSSECKey{}, err
	}
	dk := &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: dns.Fqdn(zoneName), Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags:     sk.Flags,
		Protocol:  3,
		Algorithm: sk.Algorithm,
		PublicKey: sk.PublicKey,
	}
	return loadedDNSSECKey{
		meta:   sk,
		dnskey: dk,
		signer: priv,
	}, nil
}

func pickSigningKey(keys []loadedDNSSECKey, rtype uint16) *loadedDNSSECKey {
	// Sign DNSKEY RRset with KSK (257); sign all other RRsets with ZSK (256), falling back to any active key.
	wantFlags := uint16(256)
	if rtype == dns.TypeDNSKEY {
		wantFlags = 257
	}
	for i := range keys {
		if keys[i].meta.Flags == wantFlags {
			return &keys[i]
		}
	}
	if len(keys) > 0 {
		return &keys[0]
	}
	return nil
}

// rrsigLabelCount computes RFC 4034 §3.1.3 label count (excluding the leftmost "*" wildcard label).
func rrsigLabelCount(owner string) uint8 {
	n := dns.CountLabel(owner)
	if strings.HasPrefix(owner, "*.") && n > 0 {
		n--
	}
	return uint8(n)
}

func signRRsetAt(rrs []dns.RR, signer *loadedDNSSECKey, zoneName string, validity time.Duration, now time.Time) (*dns.RRSIG, error) {
	if len(rrs) == 0 || signer == nil {
		return nil, errors.New("empty rrset or nil signer")
	}
	owner := rrs[0].Header().Name
	sig := &dns.RRSIG{
		Hdr: dns.RR_Header{
			Name:   owner,
			Rrtype: dns.TypeRRSIG,
			Class:  dns.ClassINET,
			Ttl:    rrs[0].Header().Ttl,
		},
		TypeCovered: rrs[0].Header().Rrtype,
		Algorithm:   signer.dnskey.Algorithm,
		Labels:      rrsigLabelCount(owner),
		OrigTtl:     rrs[0].Header().Ttl,
		Expiration:  uint32(now.Add(validity).Unix()),
		Inception:   uint32(now.Add(-5 * time.Minute).Unix()),
		KeyTag:      signer.dnskey.KeyTag(),
		SignerName:  dns.Fqdn(zoneName),
	}
	if err := sig.Sign(signer.signer, rrs); err != nil {
		return nil, err
	}
	return sig, nil
}

// signRRset signs an RRset at time.Now().UTC() (kept for baseline benchmarks/tests).
func signRRset(rrs []dns.RR, signer *loadedDNSSECKey, zoneName string, validity time.Duration) (*dns.RRSIG, error) {
	return signRRsetAt(rrs, signer, zoneName, validity, time.Now().UTC())
}

// canonicalNameLess implements RFC 4034 §6.1 canonical DNS name ordering (right-to-left labels).
func canonicalNameLess(a, b string) bool {
	la := dns.SplitDomainName(strings.ToLower(dns.Fqdn(a)))
	lb := dns.SplitDomainName(strings.ToLower(dns.Fqdn(b)))
	ia, ib := len(la)-1, len(lb)-1
	for ia >= 0 && ib >= 0 {
		if la[ia] != lb[ib] {
			return la[ia] < lb[ib]
		}
		ia--
		ib--
	}
	return len(la) < len(lb)
}

func keyTagFingerprint(keys []loadedDNSSECKey) string {
	if len(keys) == 0 {
		return ""
	}
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k.dnskey.PublicKey
	}
	sort.Strings(parts)
	return strings.Join(parts, "|")
}

func sigNeedsRefresh(sig *dns.RRSIG, validity time.Duration, now time.Time) bool {
	if sig == nil {
		return true
	}
	exp := time.Unix(int64(sig.Expiration), 0).UTC()
	// Refresh once the signature enters the final 1/3 of its validity window.
	return exp.Sub(now) <= validity/3
}

func rrsetsEqual(a, b []dns.RR) bool {
	if len(a) != len(b) {
		return false
	}
	if len(a) == 0 {
		return true
	}
	if len(a) == 1 {
		return a[0].String() == b[0].String()
	}
	sa := make([]string, len(a))
	sb := make([]string, len(b))
	for i := range a {
		sa[i] = a[i].String()
		sb[i] = b[i].String()
	}
	sort.Strings(sa)
	sort.Strings(sb)
	for i := range sa {
		if sa[i] != sb[i] {
			return false
		}
	}
	return true
}

// buildPrecomputedDNSSEC pre-computes all RRSIGs and NSEC or NSEC3 chains for zr.
// When prev is non-nil and shares the same mode/keys/parameters, unchanged & non-expiring
// RRSIGs (including unchanged NSEC/NSEC3 links) are reused incrementally with zero crypto.
func buildPrecomputedDNSSEC(
	zr *zoneRuntime,
	mode string,
	nsec3Iter uint16,
	nsec3Salt string,
	validity time.Duration,
	prev *zoneRuntime,
	now time.Time,
) *precomputedDNSSEC {
	if len(zr.keys) == 0 {
		return nil
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "nsec3" {
		mode = "nsec"
	}
	nsec3Salt = strings.ToUpper(strings.TrimSpace(nsec3Salt))
	if validity <= 0 {
		validity = 720 * time.Hour
	}

	ktSig := keyTagFingerprint(zr.keys)
	var prevDNSSEC *precomputedDNSSEC
	var prevRecords map[string]map[uint16][]dns.RR
	if prev != nil && prev.dnssec != nil &&
		prev.dnssec.mode == mode &&
		prev.dnssec.keyTagSig == ktSig &&
		prev.dnssec.nsec3Iter == nsec3Iter &&
		prev.dnssec.nsec3Salt == nsec3Salt {
		prevDNSSEC = prev.dnssec
		prevRecords = prev.records
	}

	out := &precomputedDNSSEC{
		mode:        mode,
		keyTagSig:   ktSig,
		rrsigs:      make(map[rrsetSigKey]*dns.RRSIG, len(zr.names)*2),
		sigValidity: validity,
	}

	recordEarliest := func(sig *dns.RRSIG) {
		if sig == nil {
			return
		}
		exp := time.Unix(int64(sig.Expiration), 0).UTC()
		if out.earliestExp.IsZero() || exp.Before(out.earliestExp) {
			out.earliestExp = exp
		}
	}

	// If NSEC3 mode is active, ensure apex carries NSEC3PARAM (RFC 5155 §4) before signing RRsets.
	if mode == "nsec3" {
		param := &dns.NSEC3PARAM{
			Hdr: dns.RR_Header{
				Name:   zr.zone.Name,
				Rrtype: dns.TypeNSEC3PARAM,
				Class:  dns.ClassINET,
				Ttl:    zr.zone.MinTTL,
			},
			Hash:       dns.SHA1,
			Flags:      0,
			Iterations: nsec3Iter,
			SaltLength: uint8(len(nsec3Salt) / 2),
			Salt:       nsec3Salt,
		}
		out.nsec3Param = param
		out.nsec3Salt = nsec3Salt
		out.nsec3Iter = nsec3Iter
		if zr.records[zr.zone.Name] == nil {
			zr.records[zr.zone.Name] = make(map[uint16][]dns.RR)
		}
		zr.records[zr.zone.Name][dns.TypeNSEC3PARAM] = []dns.RR{param}
	}

	// 1. Pre-sign (or incrementally reuse) every authoritative RRset in the zone.
	// RFC 4035 §2.2: non-apex delegation NS RRsets are never signed by the parent zone.
	for owner, typesMap := range zr.records {
		for rtype, rrs := range typesMap {
			if rtype == dns.TypeRRSIG || rtype == dns.TypeNSEC || rtype == dns.TypeNSEC3 || len(rrs) == 0 {
				continue
			}
			if rtype == dns.TypeNS && owner != zr.zone.Name {
				continue
			}
			k := rrsetSigKey{owner: owner, rtype: rtype}
			if prevDNSSEC != nil {
				if oldSig, ok := prevDNSSEC.rrsigs[k]; ok && !sigNeedsRefresh(oldSig, validity, now) {
					if prevRecords != nil && rrsetsEqual(prevRecords[owner][rtype], rrs) {
						out.rrsigs[k] = oldSig
						recordEarliest(oldSig)
						continue
					}
				}
			}
			signer := pickSigningKey(zr.keys, rtype)
			if sig, err := signRRsetAt(rrs, signer, zr.zone.Name, validity, now); err == nil {
				out.rrsigs[k] = sig
				out.signedCount++
				recordEarliest(sig)
			}
		}
	}

	// 2. Build and pre-sign (or incrementally reuse) NSEC or NSEC3 denial-of-existence chain.
	if mode == "nsec3" {
		buildNSEC3Chain(zr, out, prevDNSSEC, validity, now, recordEarliest)
	} else {
		buildNSECChain(zr, out, prevDNSSEC, validity, now, recordEarliest)
	}

	return out
}

func buildNSECChain(
	zr *zoneRuntime,
	out *precomputedDNSSEC,
	prevDNSSEC *precomputedDNSSEC,
	validity time.Duration,
	now time.Time,
	recordEarliest func(*dns.RRSIG),
) {
	out.nsecRecords = make(map[string]*dns.NSEC, len(zr.names))
	out.nsecRRSIGs = make(map[string]*dns.RRSIG, len(zr.names))
	if len(zr.names) == 0 {
		return
	}
	signer := pickSigningKey(zr.keys, dns.TypeNSEC)
	for i, owner := range zr.names {
		nextDomain := zr.names[(i+1)%len(zr.names)]
		types := collectOwnerTypesForZone(zr, owner, true)
		nsec := &dns.NSEC{
			Hdr:        dns.RR_Header{Name: owner, Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: zr.zone.MinTTL},
			NextDomain: nextDomain,
			TypeBitMap: types,
		}
		out.nsecRecords[owner] = nsec

		// Incremental reuse: if NSEC link + type bitmap are unchanged and signature is fresh, skip ECDSA!
		if prevDNSSEC != nil && prevDNSSEC.nsecRecords != nil {
			if oldNSEC, ok := prevDNSSEC.nsecRecords[owner]; ok && oldNSEC.String() == nsec.String() {
				if oldSig, hasSig := prevDNSSEC.nsecRRSIGs[owner]; hasSig && !sigNeedsRefresh(oldSig, validity, now) {
					out.nsecRRSIGs[owner] = oldSig
					recordEarliest(oldSig)
					continue
				}
			}
		}
		if sig, err := signRRsetAt([]dns.RR{nsec}, signer, zr.zone.Name, validity, now); err == nil {
			out.nsecRRSIGs[owner] = sig
			out.signedCount++
			recordEarliest(sig)
		}
	}
}

func buildNSEC3Chain(
	zr *zoneRuntime,
	out *precomputedDNSSEC,
	prevDNSSEC *precomputedDNSSEC,
	validity time.Duration,
	now time.Time,
	recordEarliest func(*dns.RRSIG),
) {
	// RFC 5155 §7.1: collect all authoritative owners AND intermediate Empty Non-Terminals (ENTs).
	ownerTypes := make(map[string][]uint16, len(zr.names)*2)
	zoneApex := zr.zone.Name
	for _, owner := range zr.names {
		ownerTypes[owner] = collectOwnerTypesForZone(zr, owner, false)
		// Walk parent labels up to zone apex to materialize ENTs (empty type bitmap).
		cur := owner
		for cur != zoneApex && len(cur) > len(zoneApex) {
			dot := strings.IndexByte(cur, '.')
			if dot < 0 || dot == len(cur)-1 {
				break
			}
			cur = cur[dot+1:]
			if _, exists := ownerTypes[cur]; !exists {
				ownerTypes[cur] = nil
			}
		}
	}

	type rawHash struct {
		hash  string
		types []uint16
	}
	byHash := make(map[string]rawHash, len(ownerTypes))
	for owner, types := range ownerTypes {
		h := dns.HashName(owner, dns.SHA1, out.nsec3Iter, out.nsec3Salt)
		byHash[h] = rawHash{hash: h, types: types}
	}

	hashes := make([]string, 0, len(byHash))
	for h := range byHash {
		hashes = append(hashes, h)
	}
	sort.Strings(hashes)

	out.nsec3Chain = make([]nsec3Entry, len(hashes))
	out.nsec3ByHash = make(map[string]int, len(hashes))
	signer := pickSigningKey(zr.keys, dns.TypeNSEC3)

	// Index previous NSEC3 chain by hashLabel for O(1) incremental reuse.
	for i, h := range hashes {
		nextHash := hashes[(i+1)%len(hashes)]
		owner := strings.ToLower(h) + "." + zoneApex
		rr := &dns.NSEC3{
			Hdr:        dns.RR_Header{Name: owner, Rrtype: dns.TypeNSEC3, Class: dns.ClassINET, Ttl: zr.zone.MinTTL},
			Hash:       dns.SHA1,
			Flags:      0,
			Iterations: out.nsec3Iter,
			SaltLength: uint8(len(out.nsec3Salt) / 2),
			Salt:       out.nsec3Salt,
			HashLength: 20, // SHA-1 digest is 20 bytes
			NextDomain: nextHash,
			TypeBitMap: byHash[h].types,
		}

		var sig *dns.RRSIG
		reused := false
		if prevDNSSEC != nil && prevDNSSEC.nsec3ByHash != nil {
			if prevIdx, ok := prevDNSSEC.nsec3ByHash[h]; ok && prevIdx < len(prevDNSSEC.nsec3Chain) {
				old := prevDNSSEC.nsec3Chain[prevIdx]
				if old.rr != nil && old.rr.String() == rr.String() && !sigNeedsRefresh(old.rrsig, validity, now) {
					sig = old.rrsig
					reused = true
				}
			}
		}
		if !reused {
			if s, err := signRRsetAt([]dns.RR{rr}, signer, zr.zone.Name, validity, now); err == nil {
				sig = s
				out.signedCount++
			}
		}
		recordEarliest(sig)
		out.nsec3Chain[i] = nsec3Entry{
			hashLabel: h,
			owner:     owner,
			rr:        rr,
			rrsig:     sig,
		}
		out.nsec3ByHash[h] = i
	}
}

func collectOwnerTypesForZone(zr *zoneRuntime, owner string, includeNSEC bool) []uint16 {
	typesMap := zr.records[owner]
	seen := make(map[uint16]struct{}, len(typesMap)+3)
	types := make([]uint16, 0, len(typesMap)+3)
	hasSignedRRset := false
	for rt, rrs := range typesMap {
		if len(rrs) == 0 || rt == dns.TypeRRSIG || rt == dns.TypeNSEC || rt == dns.TypeNSEC3 {
			continue
		}
		seen[rt] = struct{}{}
		types = append(types, rt)
		if !(rt == dns.TypeNS && owner != zr.zone.Name) {
			hasSignedRRset = true
		}
	}
	// Include delegation NS in NSEC/NSEC3 bitmap for zone cuts (RFC 4035 §2.3).
	if cut, isCut := zr.delegations[owner]; isCut && len(cut.ns) > 0 {
		if _, ok := seen[dns.TypeNS]; !ok {
			seen[dns.TypeNS] = struct{}{}
			types = append(types, dns.TypeNS)
		}
	}
	if hasSignedRRset {
		if _, ok := seen[dns.TypeRRSIG]; !ok {
			types = append(types, dns.TypeRRSIG)
		}
	}
	if includeNSEC {
		if _, ok := seen[dns.TypeNSEC]; !ok {
			types = append(types, dns.TypeNSEC)
		}
	}
	sort.Slice(types, func(i, j int) bool { return types[i] < types[j] })
	return types
}

// attachPrecomputedDelegationNoDSProof attaches the pre-signed NSEC or NSEC3 record proving
// that no DS RRset exists at an insecure delegation cut (RFC 4035 §3.1.4.1).
func attachPrecomputedDelegationNoDSProof(resp *dns.Msg, zr *zoneRuntime, cutOwner string) {
	ds := zr.dnssec
	if ds == nil {
		return
	}
	if ds.mode == "nsec3" {
		h := dns.HashName(cutOwner, dns.SHA1, ds.nsec3Iter, ds.nsec3Salt)
		if idx, ok := ds.nsec3ByHash[h]; ok {
			e := &ds.nsec3Chain[idx]
			resp.Ns = append(resp.Ns, dns.Copy(e.rr))
			if e.rrsig != nil {
				resp.Ns = append(resp.Ns, dns.Copy(e.rrsig))
			}
		}
		return
	}
	if nsec, ok := ds.nsecRecords[cutOwner]; ok {
		resp.Ns = append(resp.Ns, dns.Copy(nsec))
		if sig := ds.nsecRRSIGs[cutOwner]; sig != nil {
			resp.Ns = append(resp.Ns, dns.Copy(sig))
		}
	}
}

// attachPrecomputedAnswerSigs attaches pre-signed RRSIGs to resp.Answer with ZERO crypto.
// For wildcard expansions, clones the pre-signed wildcard RRSIG with responseOwner and
// appends the pre-signed non-existence proof for qname in resp.Ns (RFC 4035 §3.1.3.2).
func attachPrecomputedAnswerSigs(resp *dns.Msg, zr *zoneRuntime, refs []answerRRsetRef, qname string) {
	ds := zr.dnssec
	if ds == nil {
		return
	}
	var wildMatched bool
	seen := make(map[rrsetSigKey]struct{}, len(refs))
	for _, ref := range refs {
		k := rrsetSigKey{owner: ref.canonicalOwner, rtype: ref.rtype}
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		if sig, ok := ds.rrsigs[k]; ok && sig != nil {
			cp := dns.Copy(sig).(*dns.RRSIG)
			if ref.isWildcard {
				cp.Hdr.Name = dns.Fqdn(ref.responseOwner)
				wildMatched = true
			}
			resp.Answer = append(resp.Answer, cp)
		}
	}
	if wildMatched {
		attachWildcardNonExistenceProof(resp, zr, qname)
	}
}

func attachWildcardNonExistenceProof(resp *dns.Msg, zr *zoneRuntime, qname string) {
	ds := zr.dnssec
	if ds == nil {
		return
	}
	if ds.mode == "nsec3" {
		if ce, nc := findClosestEncloser(zr, qname); ce != "" && nc != "" {
			if e := ds.findCoveringNSEC3(nc); e != nil {
				resp.Ns = append(resp.Ns, dns.Copy(e.rr))
				if e.rrsig != nil {
					resp.Ns = append(resp.Ns, dns.Copy(e.rrsig))
				}
			}
		}
		return
	}
	if owner := zr.findCoveringNSECOwner(qname); owner != "" {
		if nsec, ok := ds.nsecRecords[owner]; ok {
			resp.Ns = append(resp.Ns, dns.Copy(nsec))
			if sig := ds.nsecRRSIGs[owner]; sig != nil {
				resp.Ns = append(resp.Ns, dns.Copy(sig))
			}
		}
	}
}

// attachPrecomputedNegativeProof attaches pre-signed RRSIG(SOA) and NSEC/NSEC3 records
// for NXDOMAIN or NODATA responses with ZERO ECDSA crypto on the query hot path.
func attachPrecomputedNegativeProof(resp *dns.Msg, zr *zoneRuntime, qname string, isNXDOMAIN bool) {
	ds := zr.dnssec
	if ds == nil {
		return
	}
	// 1. Pre-signed SOA RRSIG.
	if soaSig := ds.rrsigs[rrsetSigKey{owner: zr.zone.Name, rtype: dns.TypeSOA}]; soaSig != nil {
		resp.Ns = append(resp.Ns, dns.Copy(soaSig))
	}

	// 2. NSEC3 (RFC 5155) or NSEC (RFC 4034) proof.
	if ds.mode == "nsec3" {
		attachNSEC3NegativeProof(resp, zr, qname, isNXDOMAIN)
		return
	}

	if !isNXDOMAIN {
		// NODATA: exact NSEC for qname (or covering NSEC if qname is an ENT).
		if nsec, ok := ds.nsecRecords[qname]; ok {
			resp.Ns = append(resp.Ns, dns.Copy(nsec))
			if sig := ds.nsecRRSIGs[qname]; sig != nil {
				resp.Ns = append(resp.Ns, dns.Copy(sig))
			}
			return
		}
	}

	// NXDOMAIN (or ENT NODATA): covering NSEC for qname + covering NSEC for wildcard at closest encloser.
	added := make(map[string]struct{}, 2)
	addNSEC := func(owner string) {
		if owner == "" {
			return
		}
		if _, dup := added[owner]; dup {
			return
		}
		if nsec, ok := ds.nsecRecords[owner]; ok {
			added[owner] = struct{}{}
			resp.Ns = append(resp.Ns, dns.Copy(nsec))
			if sig := ds.nsecRRSIGs[owner]; sig != nil {
				resp.Ns = append(resp.Ns, dns.Copy(sig))
			}
		}
	}

	addNSEC(zr.findCoveringNSECOwner(qname))
	if isNXDOMAIN {
		if ce, _ := findClosestEncloser(zr, qname); ce != "" {
			addNSEC(zr.findCoveringNSECOwner("*." + ce))
		}
	}
}

func attachNSEC3NegativeProof(resp *dns.Msg, zr *zoneRuntime, qname string, isNXDOMAIN bool) {
	ds := zr.dnssec
	if ds == nil || len(ds.nsec3Chain) == 0 {
		return
	}
	added := make(map[string]struct{}, 3)
	addEntry := func(e *nsec3Entry) {
		if e == nil {
			return
		}
		if _, dup := added[e.hashLabel]; dup {
			return
		}
		added[e.hashLabel] = struct{}{}
		resp.Ns = append(resp.Ns, dns.Copy(e.rr))
		if e.rrsig != nil {
			resp.Ns = append(resp.Ns, dns.Copy(e.rrsig))
		}
	}

	if !isNXDOMAIN {
		// NODATA (RFC 5155 §7.2.3/7.2.4): exact matching NSEC3 for qname (including ENTs).
		h := dns.HashName(qname, dns.SHA1, ds.nsec3Iter, ds.nsec3Salt)
		if idx, ok := ds.nsec3ByHash[h]; ok {
			addEntry(&ds.nsec3Chain[idx])
			return
		}
	}

	// NXDOMAIN (RFC 5155 §7.2.2):
	// (a) Exact match NSEC3 for closest encloser,
	// (b) Covering NSEC3 for next closer name,
	// (c) Covering NSEC3 for wildcard at closest encloser.
	ce, nc := findClosestEncloser(zr, qname)
	if ce != "" {
		ceHash := dns.HashName(ce, dns.SHA1, ds.nsec3Iter, ds.nsec3Salt)
		if idx, ok := ds.nsec3ByHash[ceHash]; ok {
			addEntry(&ds.nsec3Chain[idx])
		}
		if nc != "" {
			addEntry(ds.findCoveringNSEC3(nc))
		}
		addEntry(ds.findCoveringNSEC3("*." + ce))
	}
}

func (ds *precomputedDNSSEC) findCoveringNSEC3(name string) *nsec3Entry {
	if len(ds.nsec3Chain) == 0 {
		return nil
	}
	h := dns.HashName(name, dns.SHA1, ds.nsec3Iter, ds.nsec3Salt)
	idx := sort.Search(len(ds.nsec3Chain), func(i int) bool {
		return ds.nsec3Chain[i].hashLabel >= h
	})
	// If exact match, return it; otherwise predecessor in the circular hash ring covers h.
	if idx < len(ds.nsec3Chain) && ds.nsec3Chain[idx].hashLabel == h {
		return &ds.nsec3Chain[idx]
	}
	prevIdx := idx - 1
	if prevIdx < 0 {
		prevIdx = len(ds.nsec3Chain) - 1
	}
	return &ds.nsec3Chain[prevIdx]
}

// findCoveringNSECOwner locates the canonical owner whose NSEC interval covers qname.
func (zr *zoneRuntime) findCoveringNSECOwner(qname string) string {
	if len(zr.names) == 0 {
		return ""
	}
	idx := sort.Search(len(zr.names), func(i int) bool {
		return !canonicalNameLess(zr.names[i], qname)
	})
	if idx < len(zr.names) && zr.names[idx] == qname {
		return zr.names[idx]
	}
	prevIdx := idx - 1
	if prevIdx < 0 {
		prevIdx = len(zr.names) - 1
	}
	return zr.names[prevIdx]
}

// findClosestEncloser walks up from qname toward zone apex returning (closestEncloser, nextCloser).
func findClosestEncloser(zr *zoneRuntime, qname string) (ce string, nc string) {
	cur := strings.ToLower(dns.Fqdn(qname))
	apex := zr.zone.Name
	for cur != apex && len(cur) > len(apex) {
		dot := strings.IndexByte(cur, '.')
		if dot < 0 || dot == len(cur)-1 {
			break
		}
		parent := cur[dot+1:]
		if _, exists := zr.records[parent]; exists || zr.hasSubdomain(parent) {
			return parent, cur
		}
		cur = parent
	}
	return apex, cur
}
