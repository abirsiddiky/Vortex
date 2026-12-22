package authority

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/config"
	"github.com/vortex-dns/vortex/internal/store"
)

// ANAMEResolverFunc resolves an external ANAME/ALIAS target for A or AAAA records.
type ANAMEResolverFunc func(ctx context.Context, target string, qtype uint16, clientIP netip.Addr) ([]dns.RR, uint32, error)

type compiledView struct {
	name     string
	prefixes []netip.Prefix
}

// delegationCut represents a non-apex NS zone cut inside an authoritative parent zone,
// holding delegation NS records and in-bailiwick glue separately from authoritative zone data.
type delegationCut struct {
	owner string
	ns    []dns.RR
	glue  []dns.RR // in-bailiwick A/AAAA glue records for cut's NS targets
}

type anameEntry struct {
	target string // canonical lowercased FQDN
	ttl    uint32
}

type anameCacheEntry struct {
	rrs       []dns.RR
	expiresAt time.Time
}

type zoneRuntime struct {
	zone        store.Zone
	soa         *dns.SOA
	records     map[string]map[uint16][]dns.RR // lower FQDN -> qtype -> authoritative RRs (excludes occluded glue)
	ents        map[string]struct{}            // materialized Empty Non-Terminals (RFC 4592)
	delegations map[string]*delegationCut      // non-apex NS zone cuts
	anames      map[string]anameEntry          // apex/owner ANAME or ALIAS targets
	names       []string                       // RFC 4034 §6.1 canonically sorted unique lower FQDNs (incl. delegation cuts, excl. occluded glue)
	keys        []loadedDNSSECKey
	dnssec      *precomputedDNSSEC // pre-signed RRSIGs + NSEC/NSEC3 chain (zero hot-path crypto)
	allowTx     []netip.Prefix
	expireUnix  atomic.Int64 // secondary zone expiry timestamp (unix seconds; 0 = primary/never expires)
}

func (zr *zoneRuntime) isExpired(now time.Time) bool {
	if zr == nil || zr.zone.Type != "secondary" {
		return false
	}
	exp := zr.expireUnix.Load()
	return exp > 0 && now.Unix() >= exp
}

func (zr *zoneRuntime) remainingExpireSeconds(now time.Time) uint32 {
	if zr == nil || zr.soa == nil {
		return 0
	}
	if zr.zone.Type != "secondary" {
		return zr.soa.Expire
	}
	exp := zr.expireUnix.Load()
	if exp <= 0 {
		return zr.soa.Expire
	}
	rem := exp - now.Unix()
	if rem <= 0 {
		return 0
	}
	return uint32(rem)
}

type loadedDNSSECKey struct {
	meta   store.DNSSECKey
	dnskey *dns.DNSKEY
	signer *ecdsa.PrivateKey
}

type authSnapshot struct {
	enabled           bool
	localZonesEnabled bool
	dnssecEnabled     bool
	sigValidity     time.Duration
	proofMode       string
	nsec3Iter       uint16
	nsec3Salt       string
	views           []compiledView
	zonesByView     map[string]map[string]*zoneRuntime // view -> lower zone FQDN -> runtime
	tsigKeys        map[string]loadedTSIGKey           // canonical lowercased key FQDN -> key
	defaultAllowTx  []netip.Prefix
	allowNotifyFrom []netip.Prefix
	zoneCount       int
}

// Engine is the authoritative DNS server engine supporting primary/secondary zones,
// split-horizon views, RFC 4592 wildcards/ENTs, dual-pointer zone cuts (NS/DS/glue),
// DNAME synthesis, apex ANAME/ALIAS flattening, AXFR/IXFR, NOTIFY, BIND import/export,
// and pre-computed incremental ECDSA P-256 DNSSEC signing (NSEC/NSEC3).
type Engine struct {
	store  store.ZoneStore
	cfg    atomic.Pointer[config.AuthorityConfig]
	snap   atomic.Pointer[authSnapshot]
	logger *slog.Logger

	anameMu       sync.RWMutex
	anameResolver ANAMEResolverFunc
	anameCache    map[string]anameCacheEntry
}

// New creates an authoritative DNS engine backed by ZoneStore.
func New(cfg config.AuthorityConfig, st store.ZoneStore, logger *slog.Logger) *Engine {
	if logger == nil {
		logger = slog.Default()
	}
	e := &Engine{
		store:      st,
		logger:     logger,
		anameCache: make(map[string]anameCacheEntry),
	}
	e.cfg.Store(&cfg)
	e.snap.Store(e.emptySnapshot(cfg))
	return e
}

// SetANAMEResolver configures the external resolver callback used for out-of-zone ANAME/ALIAS flattening.
func (e *Engine) SetANAMEResolver(fn ANAMEResolverFunc) {
	e.anameMu.Lock()
	e.anameResolver = fn
	clear(e.anameCache)
	e.anameMu.Unlock()
}

func (e *Engine) emptySnapshot(cfg config.AuthorityConfig) *authSnapshot {
	sigVal := cfg.DNSSECSigValidity.Duration
	if sigVal <= 0 {
		sigVal = 720 * time.Hour
	}
	proofMode := strings.ToLower(strings.TrimSpace(cfg.DNSSECProofMode))
	if proofMode != "nsec3" {
		proofMode = "nsec"
	}
	s := &authSnapshot{
		enabled:           cfg.Enabled,
		localZonesEnabled: cfg.LocalZonesEnabled,
		dnssecEnabled:     cfg.DNSSECEnabled,
		sigValidity:     sigVal,
		proofMode:       proofMode,
		nsec3Iter:       cfg.DNSSECNSEC3Iterations,
		nsec3Salt:       strings.ToUpper(strings.TrimSpace(cfg.DNSSECNSEC3Salt)),
		zonesByView:     make(map[string]map[string]*zoneRuntime),
		tsigKeys:        make(map[string]loadedTSIGKey),
		defaultAllowTx:  parsePrefixes(cfg.DefaultAllowTransfer),
		allowNotifyFrom: parsePrefixes(cfg.AllowNotifyFrom),
	}
	for _, tk := range cfg.TSIGKeys {
		alg, err := NormalizeTSIGAlgorithm(tk.Algorithm)
		if err != nil {
			continue
		}
		raw, err := decodeTSIGSecret(tk.Secret)
		if err != nil {
			continue
		}
		name := strings.ToLower(dns.Fqdn(strings.TrimSpace(tk.Name)))
		if name != "." {
			s.tsigKeys[name] = loadedTSIGKey{name: name, algorithm: alg, secret: raw}
		}
	}
	for _, v := range cfg.Views {
		s.views = append(s.views, compiledView{
			name:     v.Name,
			prefixes: parsePrefixes(v.CIDRs),
		})
	}
	return s
}

// Reload loads all zones, records, and DNSSEC keys from storage and atomically swaps the active view.
func (e *Engine) Reload(ctx context.Context) error {
	cfg := *e.cfg.Load()
	s := e.emptySnapshot(cfg)
	if e.store == nil || !cfg.Enabled {
		e.snap.Store(s)
		return nil
	}

	zones, err := e.store.ListZones(ctx)
	if err != nil {
		return fmt.Errorf("list zones: %w", err)
	}
	if dbKeys, err := e.store.ListTSIGKeys(ctx); err == nil {
		for _, tk := range dbKeys {
			alg, aerr := NormalizeTSIGAlgorithm(tk.Algorithm)
			if aerr != nil {
				continue
			}
			raw, derr := decodeTSIGSecret(tk.Secret)
			if derr != nil {
				continue
			}
			name := strings.ToLower(dns.Fqdn(strings.TrimSpace(tk.Name)))
			if name != "." {
				s.tsigKeys[name] = loadedTSIGKey{name: name, algorithm: alg, secret: raw}
			}
		}
	}

	prevSnap := e.snap.Load()
	now := time.Now().UTC()
	for _, z := range zones {
		var prevZR *zoneRuntime
		if prevSnap != nil && prevSnap.zonesByView[z.View] != nil {
			prevZR = prevSnap.zonesByView[z.View][strings.ToLower(dns.Fqdn(z.Name))]
		}
		zr, err := e.compileZone(ctx, z, s, prevZR, now)
		if err != nil {
			e.logger.Error("failed compiling zone", "zone", z.Name, "view", z.View, "err", err)
			continue
		}
		if s.zonesByView[z.View] == nil {
			s.zonesByView[z.View] = make(map[string]*zoneRuntime)
		}
		s.zonesByView[z.View][strings.ToLower(dns.Fqdn(z.Name))] = zr
		s.zoneCount++
	}

	e.snap.Store(s)
	return nil
}

// UpdateConfig hot-reloads authority configuration.
func (e *Engine) UpdateConfig(ctx context.Context, cfg config.AuthorityConfig) error {
	e.cfg.Store(&cfg)
	return e.Reload(ctx)
}

func (e *Engine) compileZone(
	ctx context.Context,
	z store.Zone,
	s *authSnapshot,
	prevZR *zoneRuntime,
	now time.Time,
) (*zoneRuntime, error) {
	zoneName := strings.ToLower(dns.Fqdn(z.Name))
	z.Name = zoneName
	primaryNS := z.PrimaryNS
	if primaryNS == "" {
		primaryNS = "ns1." + zoneName
	}
	adminEmail := z.AdminEmail
	if adminEmail == "" {
		adminEmail = "hostmaster." + zoneName
	}
	soa := &dns.SOA{
		Hdr:     dns.RR_Header{Name: zoneName, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: z.MinTTL},
		Ns:      dns.Fqdn(primaryNS),
		Mbox:    dns.Fqdn(adminEmail),
		Serial:  z.Serial,
		Refresh: z.Refresh,
		Retry:   z.Retry,
		Expire:  z.Expire,
		Minttl:  z.MinTTL,
	}

	recs, err := e.store.ListRecords(ctx, z.ID)
	if err != nil {
		return nil, err
	}

	rawMap := make(map[string]map[uint16][]dns.RR)
	anames := make(map[string]anameEntry)
	addRawRR := func(rr dns.RR) {
		owner := strings.ToLower(dns.Fqdn(rr.Header().Name))
		if rawMap[owner] == nil {
			rawMap[owner] = make(map[uint16][]dns.RR)
		}
		rtype := rr.Header().Rrtype
		rawMap[owner][rtype] = append(rawMap[owner][rtype], rr)
	}

	addRawRR(soa)
	for _, r := range recs {
		if r.Disabled {
			continue
		}
		rtypeUpper := strings.ToUpper(strings.TrimSpace(r.Type))
		if rtypeUpper == "ANAME" || rtypeUpper == "ALIAS" {
			owner := normalizeRecordOwner(zoneName, r.Name)
			target := strings.TrimSpace(r.Value)
			if target != "" {
				if !strings.HasSuffix(target, ".") {
					target = dns.Fqdn(target)
				}
				ttl := r.TTL
				if ttl == 0 {
					ttl = 300
				}
				anames[owner] = anameEntry{target: strings.ToLower(target), ttl: ttl}
			}
			continue
		}
		rr, err := recordToDNSRR(zoneName, r)
		if err != nil {
			e.logger.Warn("skipping invalid record", "zone", zoneName, "record_id", r.ID, "err", err)
			continue
		}
		if rr.Header().Rrtype == dns.TypeSOA {
			continue // zone-level SOA is canonical
		}
		addRawRR(rr)
	}

	// Ensure apex has at least one NS record if none provided.
	if len(rawMap[zoneName][dns.TypeNS]) == 0 {
		addRawRR(&dns.NS{
			Hdr: dns.RR_Header{Name: zoneName, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: z.MinTTL},
			Ns:  dns.Fqdn(primaryNS),
		})
	}

	// Identify active non-apex NS zone cuts (shallowest cut wins when nested NS records exist).
	candidateCuts := make([]string, 0)
	for owner, tmap := range rawMap {
		if owner != zoneName && len(tmap[dns.TypeNS]) > 0 {
			candidateCuts = append(candidateCuts, owner)
		}
	}
	// Sort shallowest (fewest labels) first so sub-cuts beneath an active cut are treated as occluded.
	sort.Slice(candidateCuts, func(i, j int) bool {
		return dns.CountLabel(candidateCuts[i]) < dns.CountLabel(candidateCuts[j])
	})
	delegations := make(map[string]*delegationCut)
	for _, cutOwner := range candidateCuts {
		if findStrictParentCut(cutOwner, zoneName, delegations) != "" {
			continue
		}
		delegations[cutOwner] = &delegationCut{
			owner: cutOwner,
			ns:    append([]dns.RR(nil), rawMap[cutOwner][dns.TypeNS]...),
		}
	}

	// Partition rawMap into authoritative rmap vs occluded glue beneath delegation cuts.
	rmap := make(map[string]map[uint16][]dns.RR, len(rawMap))
	for owner, tmap := range rawMap {
		if cut, isCut := delegations[owner]; isCut {
			// At a delegation cut owner: NS is non-authoritative referral data; DS stays authoritative & signed.
			if dsRRs := tmap[dns.TypeDS]; len(dsRRs) > 0 {
				rmap[owner] = map[uint16][]dns.RR{dns.TypeDS: dsRRs}
			}
			// Collect any in-bailiwick glue A/AAAA placed at the cut owner itself if matching an NS target.
			collectCutGlue(cut, owner, tmap)
			continue
		}
		if parentCut := findStrictParentCut(owner, zoneName, delegations); parentCut != "" {
			// Strictly beneath a delegation cut: occluded from authoritative answers & DNSSEC; collect as glue.
			collectCutGlue(delegations[parentCut], owner, tmap)
			delete(anames, owner)
			continue
		}
		rmap[owner] = tmap
	}
	// Also attach in-zone A/AAAA records (outside the cut, e.g. ns1.example.com. for sub.example.com.) as additional glue.
	for _, cut := range delegations {
		for _, rr := range cut.ns {
			nsRR, ok := rr.(*dns.NS)
			if !ok {
				continue
			}
			nsHost := strings.ToLower(dns.Fqdn(nsRR.Ns))
			if nsHost == cut.owner || strings.HasSuffix(nsHost, "."+cut.owner) {
				continue // already collected above
			}
			if tmap, exists := rmap[nsHost]; exists {
				cut.glue = append(cut.glue, tmap[dns.TypeA]...)
				cut.glue = append(cut.glue, tmap[dns.TypeAAAA]...)
			}
		}
	}

	var keys []loadedDNSSECKey
	if s.dnssecEnabled && z.DNSSECEnabled {
		storedKeys, err := e.ensureDNSSECKeys(ctx, z)
		if err != nil {
			e.logger.Error("dnssec key setup failed", "zone", zoneName, "err", err)
		} else {
			for _, sk := range storedKeys {
				if !sk.Active {
					continue
				}
				lk, err := loadDNSSECKey(zoneName, sk)
				if err != nil {
					e.logger.Error("load dnssec key failed", "zone", zoneName, "key_tag", sk.KeyTag, "err", err)
					continue
				}
				keys = append(keys, lk)
				if rmap[zoneName] == nil {
					rmap[zoneName] = make(map[uint16][]dns.RR)
				}
				rmap[zoneName][dns.TypeDNSKEY] = append(rmap[zoneName][dns.TypeDNSKEY], lk.dnskey)
			}
		}
	}

	// Build unique canonically sorted owner list (authoritative owners + delegation cuts + ANAME owners)
	// and materialize Empty Non-Terminals (ENTs) for O(1) RFC 4592 wildcard/NODATA checks.
	nameSet := make(map[string]struct{}, len(rmap)+len(delegations)+len(anames))
	for n := range rmap {
		nameSet[n] = struct{}{}
	}
	for n := range delegations {
		nameSet[n] = struct{}{}
	}
	for n := range anames {
		nameSet[n] = struct{}{}
	}

	ents := make(map[string]struct{})
	for n := range nameSet {
		cur := n
		for cur != zoneName && len(cur) > len(zoneName) {
			dot := strings.IndexByte(cur, '.')
			if dot < 0 || dot == len(cur)-1 {
				break
			}
			cur = cur[dot+1:]
			if _, exists := nameSet[cur]; !exists {
				ents[cur] = struct{}{}
			}
		}
	}

	names := make([]string, 0, len(nameSet))
	for n := range nameSet {
		names = append(names, n)
	}
	// RFC 4034 §6.1 canonical DNS name order (right-to-left labels) for valid NSEC chains.
	sort.Slice(names, func(i, j int) bool {
		return canonicalNameLess(names[i], names[j])
	})

	allowTx := s.defaultAllowTx
	if len(z.AllowTransfer) > 0 {
		allowTx = parsePrefixes(z.AllowTransfer)
	}

	zr := &zoneRuntime{
		zone:        z,
		soa:         soa,
		records:     rmap,
		ents:        ents,
		delegations: delegations,
		anames:      anames,
		names:       names,
		keys:        keys,
		allowTx:     allowTx,
	}
	if z.Type == "secondary" {
		expireSec := z.Expire
		if expireSec == 0 {
			expireSec = 604800
		}
		base := z.UpdatedAt
		if base.IsZero() {
			base = now
		}
		zr.expireUnix.Store(base.Add(time.Duration(expireSec) * time.Second).Unix())
	}
	if s.dnssecEnabled && z.DNSSECEnabled && len(keys) > 0 {
		zr.dnssec = buildPrecomputedDNSSEC(zr, s.proofMode, s.nsec3Iter, s.nsec3Salt, s.sigValidity, prevZR, now)
	}
	return zr, nil
}

// MatchView returns the split-horizon view name for a client IP, or "" for default view.
func (e *Engine) MatchView(clientIP netip.Addr) string {
	s := e.snap.Load()
	if s == nil || !clientIP.IsValid() {
		return ""
	}
	for _, v := range s.views {
		for _, p := range v.prefixes {
			if p.Contains(clientIP) {
				return v.name
			}
		}
	}
	return ""
}

// Lookup checks whether the server is authoritative for the question and constructs the response.
// Returns (resp, authoritative).
func (e *Engine) Lookup(req *dns.Msg, clientIP netip.Addr) (*dns.Msg, bool) {
	s := e.snap.Load()
	if s == nil || !s.enabled || req == nil || len(req.Question) == 0 {
		return nil, false
	}
	q := req.Question[0]
	qname := strings.ToLower(dns.Fqdn(q.Name))
	view := e.MatchView(clientIP)

	// Dual-pointer zone cut lookup: DS queries right at a hosted child zone's apex
	// are routed to the hosted parent zone (RFC 4035 §3.1.4.1) when present.
	zr := s.findZoneForQuery(qname, q.Qtype, view)
	if zr == nil {
		if s.localZonesEnabled {
			if localResp, ok := lookupLocalSpecialZone(req, qname, q.Qtype); ok {
				return localResp, true
			}
		}
		return nil, false
	}

	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Authoritative = true
	resp.RecursionAvailable = true

	// Secondary zone expiry enforcement (RFC 1035 §4.2.2 / Technitium IsActive = false):
	// never serve stale authoritative data once the SOA/EDNS EXPIRE timer has elapsed.
	if zr.isExpired(time.Now().UTC()) {
		resp.Authoritative = false
		resp.Rcode = dns.RcodeServerFailure
		return resp, true
	}

	wantDO := false
	wantEDNSExpire := false
	if opt := req.IsEdns0(); opt != nil {
		wantDO = opt.Do()
		if qname == zr.zone.Name && q.Qtype == dns.TypeSOA && hasEDNSExpireRequest(opt) {
			wantEDNSExpire = true
		}
	}

	// 1. Check non-apex delegation zone cuts (NS referrals, glue, and parent-side DS).
	if cut := zr.findDelegation(qname); cut != nil {
		if qname == cut.owner && q.Qtype == dns.TypeDS {
			if dsRRs := zr.records[cut.owner][dns.TypeDS]; len(dsRRs) > 0 {
				for _, rr := range dsRRs {
					resp.Answer = append(resp.Answer, dns.Copy(rr))
				}
				if wantDO && s.dnssecEnabled && zr.dnssec != nil {
					attachPrecomputedAnswerSigs(resp, zr, []answerRRsetRef{{
						canonicalOwner: cut.owner,
						responseOwner:  q.Name,
						rtype:          dns.TypeDS,
					}}, qname)
				}
			} else {
				// Insecure delegation: authoritative NODATA for DS (RFC 4035 §3.1.4.1).
				resp.Rcode = dns.RcodeSuccess
				resp.Ns = append(resp.Ns, dns.Copy(zr.soa))
				if wantDO && s.dnssecEnabled && zr.dnssec != nil {
					attachPrecomputedNegativeProof(resp, zr, qname, false)
				}
			}
			return resp, true
		}

		// Referral response: AA=0, NS in Authority (+ DS/NSEC proof if DO=1), glue in Additional.
		resp.Authoritative = false
		resp.Rcode = dns.RcodeSuccess
		for _, rr := range cut.ns {
			resp.Ns = append(resp.Ns, dns.Copy(rr))
		}
		if wantDO && s.dnssecEnabled && zr.dnssec != nil {
			if dsRRs := zr.records[cut.owner][dns.TypeDS]; len(dsRRs) > 0 {
				for _, rr := range dsRRs {
					resp.Ns = append(resp.Ns, dns.Copy(rr))
				}
				if dsSig := zr.dnssec.rrsigs[rrsetSigKey{owner: cut.owner, rtype: dns.TypeDS}]; dsSig != nil {
					resp.Ns = append(resp.Ns, dns.Copy(dsSig))
				}
			} else {
				attachPrecomputedDelegationNoDSProof(resp, zr, cut.owner)
			}
		}
		for _, rr := range cut.glue {
			resp.Extra = append(resp.Extra, dns.Copy(rr))
		}
		return resp, true
	}

	// 2. Check RFC 6672 DNAME redirection (applies only to strict subdomains of DNAME owner).
	if dnameOwner, dnameRR := zr.findDNAME(qname); dnameRR != nil {
		prefix := qname[:len(qname)-len(dnameOwner)]
		synthTarget := prefix + dns.Fqdn(dnameRR.Target)
		resp.Answer = append(resp.Answer, dns.Copy(dnameRR))
		var answerRefs []answerRRsetRef
		if wantDO {
			answerRefs = append(answerRefs, answerRRsetRef{
				canonicalOwner: dnameOwner,
				responseOwner:  dnameOwner,
				rtype:          dns.TypeDNAME,
			})
		}
		if !isValidDNSNameLength(synthTarget) {
			// RFC 6672 §3.2: synthesized target > 255 wire octets -> YXDOMAIN!
			resp.Rcode = dns.RcodeYXDomain
			if wantDO && s.dnssecEnabled && zr.dnssec != nil {
				attachPrecomputedAnswerSigs(resp, zr, answerRefs, qname)
			}
			return resp, true
		}
		// Synthesize unsigned CNAME (RFC 6672 §5.3) with owner = q.Name.
		synthCN := &dns.CNAME{
			Hdr: dns.RR_Header{
				Name:   dns.Fqdn(q.Name),
				Rrtype: dns.TypeCNAME,
				Class:  dns.ClassINET,
				Ttl:    dnameRR.Hdr.Ttl,
			},
			Target: synthTarget,
		}
		resp.Answer = append(resp.Answer, synthCN)

		// Chase synthesized target in-zone if caller asked for something other than CNAME.
		if q.Qtype != dns.TypeCNAME {
			targetLower := strings.ToLower(dns.Fqdn(synthTarget))
			if targetRRs, targetCanon, targetWild, _ := zr.findOwnerRFC4592(targetLower); targetRRs != nil {
				if finalRRs, ok := targetRRs[q.Qtype]; ok && len(finalRRs) > 0 {
					for _, rr := range finalRRs {
						resp.Answer = append(resp.Answer, cloneWithOwner(rr, synthTarget, targetWild))
					}
					if wantDO {
						answerRefs = append(answerRefs, answerRRsetRef{
							canonicalOwner: targetCanon,
							responseOwner:  synthTarget,
							rtype:          q.Qtype,
							isWildcard:     targetWild,
						})
					}
				}
			}
		}
		if wantDO && s.dnssecEnabled && zr.dnssec != nil {
			attachPrecomputedAnswerSigs(resp, zr, answerRefs, qname)
		}
		return resp, true
	}

	// 3. RFC 4592 exact, Empty Non-Terminal (ENT), or closest-encloser wildcard match.
	ownerRRs, matchedName, isWildcard, isENT := zr.findOwnerRFC4592(qname)
	if ownerRRs == nil {
		// Check if an ANAME/ALIAS-only owner exists at qname (no other RRsets besides ANAME).
		if an, hasANAME := zr.anames[qname]; hasANAME {
			if q.Qtype == dns.TypeA || q.Qtype == dns.TypeAAAA {
				if synth := e.synthesizeANAME(s, zr, view, q.Name, q.Qtype, an, clientIP); len(synth) > 0 {
					resp.Answer = append(resp.Answer, synth...)
					if wantDO && s.dnssecEnabled && zr.dnssec != nil && len(zr.keys) > 0 {
						if sig, err := signRRset(synth, pickSigningKey(zr.keys, q.Qtype), zr.zone.Name, s.sigValidity); err == nil {
							resp.Answer = append(resp.Answer, sig)
						}
					}
					return resp, true
				}
			}
			// Owner exists (via ANAME), requested type not present -> NODATA
			resp.Rcode = dns.RcodeSuccess
			resp.Ns = append(resp.Ns, dns.Copy(zr.soa))
			if wantDO && s.dnssecEnabled && zr.dnssec != nil {
				attachPrecomputedNegativeProof(resp, zr, qname, false)
			}
			return resp, true
		}

		isNXDOMAIN := !isENT
		if isNXDOMAIN {
			resp.Rcode = dns.RcodeNameError
		} else {
			resp.Rcode = dns.RcodeSuccess
		}
		resp.Ns = append(resp.Ns, dns.Copy(zr.soa))
		if wantDO && s.dnssecEnabled && zr.dnssec != nil {
			attachPrecomputedNegativeProof(resp, zr, qname, isNXDOMAIN)
		}
		return resp, true
	}

	var answerRefs []answerRRsetRef
	var dynamicSynthRRs []dns.RR

	// 4. Handle direct match, ANY, CNAME chasing, or apex/owner ANAME flattening.
	if q.Qtype == dns.TypeANY {
		for rtype, rrs := range ownerRRs {
			if rtype == dns.TypeRRSIG {
				continue
			}
			for _, rr := range rrs {
				resp.Answer = append(resp.Answer, cloneWithOwner(rr, q.Name, isWildcard))
			}
			if wantDO {
				answerRefs = append(answerRefs, answerRRsetRef{
					canonicalOwner: matchedName,
					responseOwner:  q.Name,
					rtype:          rtype,
					isWildcard:     isWildcard,
				})
			}
		}
	} else if rrs, ok := ownerRRs[q.Qtype]; ok && len(rrs) > 0 {
		for _, rr := range rrs {
			resp.Answer = append(resp.Answer, cloneWithOwner(rr, q.Name, isWildcard))
		}
		if wantDO {
			answerRefs = append(answerRefs, answerRRsetRef{
				canonicalOwner: matchedName,
				responseOwner:  q.Name,
				rtype:          q.Qtype,
				isWildcard:     isWildcard,
			})
		}
	} else if (q.Qtype == dns.TypeA || q.Qtype == dns.TypeAAAA) && hasANAMEEntry(zr, matchedName) {
		an := zr.anames[matchedName]
		if synth := e.synthesizeANAME(s, zr, view, q.Name, q.Qtype, an, clientIP); len(synth) > 0 {
			resp.Answer = append(resp.Answer, synth...)
			dynamicSynthRRs = synth
		} else {
			resp.Rcode = dns.RcodeSuccess
			resp.Ns = append(resp.Ns, dns.Copy(zr.soa))
		}
	} else if cnames, ok := ownerRRs[dns.TypeCNAME]; ok && len(cnames) > 0 {
		// Return CNAME and chase in-zone target (up to 8 hops to prevent loops).
		curName := q.Name
		curCanon := matchedName
		curIsWild := isWildcard
		seen := map[string]bool{strings.ToLower(dns.Fqdn(matchedName)): true}
		for depth := 0; depth < 8; depth++ {
			cn := cloneWithOwner(cnames[0], curName, curIsWild).(*dns.CNAME)
			resp.Answer = append(resp.Answer, cn)
			if wantDO {
				answerRefs = append(answerRefs, answerRRsetRef{
					canonicalOwner: curCanon,
					responseOwner:  curName,
					rtype:          dns.TypeCNAME,
					isWildcard:     curIsWild,
				})
			}
			target := strings.ToLower(dns.Fqdn(cn.Target))
			if seen[target] {
				break
			}
			seen[target] = true
			targetRRs, targetCanon, targetWild, _ := zr.findOwnerRFC4592(target)
			if targetRRs == nil {
				break
			}
			if finalRRs, ok := targetRRs[q.Qtype]; ok && len(finalRRs) > 0 {
				for _, rr := range finalRRs {
					resp.Answer = append(resp.Answer, cloneWithOwner(rr, cn.Target, targetWild))
				}
				if wantDO {
					answerRefs = append(answerRefs, answerRRsetRef{
						canonicalOwner: targetCanon,
						responseOwner:  cn.Target,
						rtype:          q.Qtype,
						isWildcard:     targetWild,
					})
				}
				break
			}
			nextCNAMEs, ok := targetRRs[dns.TypeCNAME]
			if !ok || len(nextCNAMEs) == 0 {
				break
			}
			cnames = nextCNAMEs
			curName = cn.Target
			curCanon = targetCanon
			curIsWild = targetWild
		}
	} else {
		// Owner exists, requested type does not -> NODATA (RFC 2308)
		resp.Rcode = dns.RcodeSuccess
		resp.Ns = append(resp.Ns, dns.Copy(zr.soa))
	}

	if wantDO && s.dnssecEnabled && zr.dnssec != nil {
		if len(dynamicSynthRRs) > 0 {
			if sig, err := signRRset(dynamicSynthRRs, pickSigningKey(zr.keys, q.Qtype), zr.zone.Name, s.sigValidity); err == nil {
				resp.Answer = append(resp.Answer, sig)
			}
		} else if len(resp.Answer) > 0 {
			attachPrecomputedAnswerSigs(resp, zr, answerRefs, qname)
		} else {
			attachPrecomputedNegativeProof(resp, zr, qname, false)
		}
	}

	// RFC 7314 EDNS EXPIRE: attach remaining expire timer on authorized SOA responses.
	if wantEDNSExpire && prefixAllows(zr.allowTx, clientIP) {
		attachEDNSExpire(resp, zr.remainingExpireSeconds(time.Now().UTC()), wantDO)
	}

	return resp, true
}

// ZoneIsActive reports whether a loaded zone is currently active (true for primary zones
// and non-expired secondary zones; false when a secondary zone has passed its EXPIRE timer).
func (e *Engine) ZoneIsActive(zoneName, view string) bool {
	s := e.snap.Load()
	if s == nil {
		return false
	}
	zr := s.zonesByView[view][strings.ToLower(dns.Fqdn(zoneName))]
	if zr == nil {
		return false
	}
	return !zr.isExpired(time.Now().UTC())
}

// SetSecondaryExpireAt sets the runtime expiry timestamp for a loaded secondary zone
// (used after RFC 7314 EDNS EXPIRE negotiation and deterministic expiry tests).
func (e *Engine) SetSecondaryExpireAt(zoneName, view string, expiresAt time.Time) {
	s := e.snap.Load()
	if s == nil {
		return
	}
	if zr := s.zonesByView[view][strings.ToLower(dns.Fqdn(zoneName))]; zr != nil && zr.zone.Type == "secondary" {
		zr.expireUnix.Store(expiresAt.UTC().Unix())
	}
}

// ZoneCount returns the number of loaded authoritative zones.
func (e *Engine) ZoneCount() int {
	if s := e.snap.Load(); s != nil {
		return s.zoneCount
	}
	return 0
}

// ZoneLastSignedCount returns how many ECDSA RRSIGs were generated on the last compile
// of (zoneName, view), useful for telemetry and incremental re-sign verification.
func (e *Engine) ZoneLastSignedCount(zoneName, view string) int {
	s := e.snap.Load()
	if s == nil {
		return 0
	}
	zr := s.zonesByView[view][strings.ToLower(dns.Fqdn(zoneName))]
	if zr == nil || zr.dnssec == nil {
		return 0
	}
	return zr.dnssec.signedCount
}

// BumpSerial increments a zone's SOA serial in RFC 1912 YYYYMMDDnn format (or serial+1 if ahead).
func BumpSerial(current uint32) uint32 {
	y, m, d := time.Now().UTC().Date()
	todayBase := uint32(y*1000000 + int(m)*10000 + d*100)
	if current < todayBase {
		return todayBase + 1
	}
	return current + 1
}

// IncrementZoneSerial persists a bumped serial, appends IXFR journal entries,
// and incrementally recompiles only the affected zone (reusing unchanged RRSIGs and NSEC/NSEC3 links).
func (e *Engine) IncrementZoneSerial(ctx context.Context, zoneID int64, changes []store.ZoneChange) (uint32, error) {
	z, err := e.store.GetZone(ctx, zoneID)
	if err != nil {
		return 0, err
	}
	oldSerial := z.Serial
	z.Serial = BumpSerial(oldSerial)
	if err := e.store.UpdateZone(ctx, z); err != nil {
		return 0, err
	}
	for i := range changes {
		changes[i].ZoneID = zoneID
		changes[i].FromSerial = oldSerial
		changes[i].ToSerial = z.Serial
	}
	if len(changes) > 0 {
		_ = e.store.AppendZoneChanges(ctx, changes)
	}
	if err := e.reloadSingleZone(ctx, *z, time.Now().UTC()); err != nil {
		return z.Serial, err
	}
	if len(z.NotifyTargets) > 0 {
		go e.SendNotify(z)
	}
	return z.Serial, nil
}

// reloadSingleZone incrementally compiles one zone against its previous runtime and atomically swaps the snapshot.
func (e *Engine) reloadSingleZone(ctx context.Context, z store.Zone, now time.Time) error {
	prev := e.snap.Load()
	if prev == nil || !prev.enabled {
		return e.Reload(ctx)
	}
	zoneKey := strings.ToLower(dns.Fqdn(z.Name))
	var prevZR *zoneRuntime
	if prev.zonesByView[z.View] != nil {
		prevZR = prev.zonesByView[z.View][zoneKey]
	}

	zr, err := e.compileZone(ctx, z, prev, prevZR, now)
	if err != nil {
		return err
	}

	// Copy-on-write snapshot swap: all other zones keep their existing pointers untouched.
	next := *prev
	next.zonesByView = make(map[string]map[string]*zoneRuntime, len(prev.zonesByView)+1)
	for v, m := range prev.zonesByView {
		cp := make(map[string]*zoneRuntime, len(m))
		for k, val := range m {
			cp[k] = val
		}
		next.zonesByView[v] = cp
	}
	if next.zonesByView[z.View] == nil {
		next.zonesByView[z.View] = make(map[string]*zoneRuntime)
	}
	if _, existed := next.zonesByView[z.View][zoneKey]; !existed {
		next.zoneCount++
	}
	next.zonesByView[z.View][zoneKey] = zr
	e.snap.Store(&next)
	return nil
}

// RefreshExpiringSignatures scans all DNSSEC-signed zones and re-signs any zone whose
// earliest RRSIG has entered the final 1/3 of its validity window, bumping the SOA serial
// and atomically swapping the snapshot without interrupting queries.
func (e *Engine) RefreshExpiringSignatures(ctx context.Context, now time.Time) (zonesRefreshed int, sigsRenewed int, err error) {
	s := e.snap.Load()
	if s == nil || !s.enabled || !s.dnssecEnabled || e.store == nil {
		return 0, 0, nil
	}
	var toRefresh []store.Zone
	for _, zones := range s.zonesByView {
		for _, zr := range zones {
			if zr.dnssec == nil || zr.dnssec.earliestExp.IsZero() {
				continue
			}
			if zr.dnssec.earliestExp.Sub(now) <= zr.dnssec.sigValidity/3 {
				toRefresh = append(toRefresh, zr.zone)
			}
		}
	}
	if len(toRefresh) == 0 {
		return 0, 0, nil
	}

	for _, z := range toRefresh {
		z.Serial = BumpSerial(z.Serial)
		if uerr := e.store.UpdateZone(ctx, &z); uerr != nil {
			err = uerr
			continue
		}
		if rerr := e.reloadSingleZone(ctx, z, now); rerr != nil {
			err = rerr
			continue
		}
		zonesRefreshed++
		sigsRenewed += e.ZoneLastSignedCount(z.Name, z.View)
		if len(z.NotifyTargets) > 0 {
			zCopy := z
			go e.SendNotify(&zCopy)
		}
	}
	return zonesRefreshed, sigsRenewed, err
}

// StartDNSSECRefreshLoop runs a background ticker that renews expiring RRSIGs
// in the final 1/3 of their validity period.
func (e *Engine) StartDNSSECRefreshLoop(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(1 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				zones, sigs, err := e.RefreshExpiringSignatures(ctx, time.Now().UTC())
				if err != nil {
					e.logger.Warn("DNSSEC background signature refresh error", "err", err)
				} else if zones > 0 {
					e.logger.Info("DNSSEC signatures refreshed", "zones", zones, "signatures", sigs)
				}
			}
		}
	}()
}

// findZoneForQuery implements dual-pointer zone lookup:
// For normal queries, the deepest matching zone wins. For DS queries at a child zone's apex,
// RFC 4035 §3.1.4.1 requires answering from the parent zone if Vortex also hosts the parent.
func (s *authSnapshot) findZoneForQuery(qname string, qtype uint16, view string) *zoneRuntime {
	zr := s.findZone(qname, view)
	if zr != nil && qtype == dns.TypeDS && zr.zone.Name == qname && qname != "." {
		if idx := strings.IndexByte(qname, '.'); idx >= 0 && idx < len(qname)-1 {
			parentName := qname[idx+1:]
			if parentZR := s.findZone(parentName, view); parentZR != nil {
				return parentZR
			}
		}
	}
	return zr
}

func (s *authSnapshot) findZone(qname, view string) *zoneRuntime {
	lookupIn := func(v string) *zoneRuntime {
		zones := s.zonesByView[v]
		if len(zones) == 0 {
			return nil
		}
		cur := qname
		for {
			if zr, ok := zones[cur]; ok {
				return zr
			}
			idx := strings.IndexByte(cur, '.')
			if idx < 0 || idx == len(cur)-1 {
				break
			}
			cur = cur[idx+1:]
		}
		if zr, ok := zones["."]; ok {
			return zr
		}
		return nil
	}
	if view != "" {
		if zr := lookupIn(view); zr != nil {
			return zr
		}
	}
	return lookupIn("")
}

// findOwnerRFC4592 implements strict RFC 4592 closest-encloser wildcard and ENT resolution.
// Wildcard synthesis stops at the closest existing encloser (including Empty Non-Terminals)
// and never synthesizes across an intermediate ENT.
func (zr *zoneRuntime) findOwnerRFC4592(qname string) (rrs map[uint16][]dns.RR, matchedName string, isWildcard bool, isENT bool) {
	if r, ok := zr.records[qname]; ok {
		return r, qname, false, false
	}
	if _, ok := zr.ents[qname]; ok {
		return nil, "", false, true
	}

	// Walk upward to find the closest existing encloser (authoritative owner, ENT, ANAME, or delegation).
	cur := qname
	for len(cur) > len(zr.zone.Name) {
		idx := strings.IndexByte(cur, '.')
		if idx < 0 || idx == len(cur)-1 {
			break
		}
		parent := cur[idx+1:]
		_, hasRec := zr.records[parent]
		_, hasENT := zr.ents[parent]
		_, hasAN := zr.anames[parent]
		_, hasDel := zr.delegations[parent]
		if hasRec || hasENT || hasAN || hasDel {
			// Closest encloser found! Only "*." + parent may synthesize (RFC 4592 §2.2.1).
			wild := "*." + parent
			if r, ok := zr.records[wild]; ok {
				return r, wild, true, false
			}
			return nil, "", false, false
		}
		cur = parent
	}
	return nil, "", false, false
}

func (zr *zoneRuntime) hasSubdomain(qname string) bool {
	_, ok := zr.ents[qname]
	return ok
}

// findDelegation returns the active non-apex NS zone cut at or above qname, if any.
func (zr *zoneRuntime) findDelegation(qname string) *delegationCut {
	if len(zr.delegations) == 0 || qname == zr.zone.Name {
		return nil
	}
	cur := qname
	for cur != zr.zone.Name && len(cur) > len(zr.zone.Name) {
		if cut, ok := zr.delegations[cur]; ok {
			return cut
		}
		idx := strings.IndexByte(cur, '.')
		if idx < 0 || idx == len(cur)-1 {
			break
		}
		cur = cur[idx+1:]
	}
	return nil
}

// findDNAME returns the deepest strict ancestor of qname that carries a DNAME RR (RFC 6672 §3.2).
func (zr *zoneRuntime) findDNAME(qname string) (string, *dns.DNAME) {
	cur := qname
	for len(cur) > len(zr.zone.Name) {
		idx := strings.IndexByte(cur, '.')
		if idx < 0 || idx == len(cur)-1 {
			break
		}
		parent := cur[idx+1:]
		if tmap, ok := zr.records[parent]; ok {
			if dnames := tmap[dns.TypeDNAME]; len(dnames) > 0 {
				if dn, ok := dnames[0].(*dns.DNAME); ok {
					return parent, dn
				}
			}
		}
		if parent == zr.zone.Name {
			break
		}
		cur = parent
	}
	return "", nil
}

func findStrictParentCut(owner, zoneName string, delegations map[string]*delegationCut) string {
	cur := owner
	for cur != zoneName && len(cur) > len(zoneName) {
		idx := strings.IndexByte(cur, '.')
		if idx < 0 || idx == len(cur)-1 {
			break
		}
		parent := cur[idx+1:]
		if _, ok := delegations[parent]; ok {
			return parent
		}
		cur = parent
	}
	return ""
}

func collectCutGlue(cut *delegationCut, owner string, tmap map[uint16][]dns.RR) {
	if cut == nil {
		return
	}
	// Attach A/AAAA glue iff owner matches one of this delegation's NS target hostnames.
	matchesNS := false
	for _, rr := range cut.ns {
		if ns, ok := rr.(*dns.NS); ok && strings.EqualFold(dns.Fqdn(ns.Ns), owner) {
			matchesNS = true
			break
		}
	}
	if !matchesNS {
		return
	}
	cut.glue = append(cut.glue, tmap[dns.TypeA]...)
	cut.glue = append(cut.glue, tmap[dns.TypeAAAA]...)
}

func normalizeRecordOwner(zoneName, raw string) string {
	owner := strings.TrimSpace(raw)
	if owner == "" || owner == "@" {
		return zoneName
	}
	if !strings.HasSuffix(owner, ".") {
		owner = owner + "." + zoneName
	}
	return strings.ToLower(dns.Fqdn(owner))
}

func hasANAMEEntry(zr *zoneRuntime, owner string) bool {
	if zr == nil || len(zr.anames) == 0 {
		return false
	}
	_, ok := zr.anames[owner]
	return ok
}

// isValidDNSNameLength validates RFC 1035 / RFC 6672 §3.2 maximum wire length (255 octets, labels <= 63).
func isValidDNSNameLength(name string) bool {
	fqdn := dns.Fqdn(name)
	labels := dns.SplitDomainName(fqdn)
	wireLen := 1 // root 0x00 terminator
	for _, l := range labels {
		if len(l) == 0 || len(l) > 63 {
			return false
		}
		wireLen += 1 + len(l)
	}
	return wireLen <= 255
}

func (e *Engine) synthesizeANAME(
	s *authSnapshot,
	zr *zoneRuntime,
	view string,
	owner string,
	qtype uint16,
	an anameEntry,
	clientIP netip.Addr,
) []dns.RR {
	target := an.target
	var resolved []dns.RR
	minTTL := an.ttl

	// 1. Check local authoritative zones first (same zone or sibling hosted zone).
	if targetZR := s.findZone(target, view); targetZR != nil {
		if rrs, _, _, _ := targetZR.findOwnerRFC4592(target); rrs != nil {
			if direct := rrs[qtype]; len(direct) > 0 {
				resolved = direct
			}
		}
	}

	// 2. Otherwise consult short-TTL ANAME cache + configured external ANAMEResolver.
	if len(resolved) == 0 {
		cacheKey := fmt.Sprintf("%s|%d", target, qtype)
		now := time.Now()
		e.anameMu.RLock()
		entry, ok := e.anameCache[cacheKey]
		fn := e.anameResolver
		e.anameMu.RUnlock()

		if ok && now.Before(entry.expiresAt) {
			resolved = entry.rrs
		} else if fn != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			rrs, ttl, err := fn(ctx, target, qtype, clientIP)
			cancel()
			if err == nil && len(rrs) > 0 {
				resolved = rrs
				if ttl == 0 {
					ttl = 60
				}
				if ttl < minTTL || minTTL == 0 {
					minTTL = ttl
				}
				e.anameMu.Lock()
				e.anameCache[cacheKey] = anameCacheEntry{
					rrs:       rrs,
					expiresAt: now.Add(time.Duration(ttl) * time.Second),
				}
				e.anameMu.Unlock()
			}
		}
	}

	if len(resolved) == 0 {
		return nil
	}
	out := make([]dns.RR, 0, len(resolved))
	for _, rr := range resolved {
		if rr.Header().Rrtype != qtype {
			continue
		}
		cp := dns.Copy(rr)
		cp.Header().Name = dns.Fqdn(owner)
		if minTTL > 0 && (cp.Header().Ttl == 0 || cp.Header().Ttl > minTTL) {
			cp.Header().Ttl = minTTL
		}
		out = append(out, cp)
	}
	return out
}

func cloneWithOwner(rr dns.RR, owner string, rewriteOwner bool) dns.RR {
	cp := dns.Copy(rr)
	if rewriteOwner {
		cp.Header().Name = dns.Fqdn(owner)
	}
	return cp
}

func recordToDNSRR(zoneName string, r store.Record) (dns.RR, error) {
	owner := r.Name
	if owner == "" || owner == "@" {
		owner = zoneName
	} else if !strings.HasSuffix(owner, ".") {
		owner = owner + "." + zoneName
	}
	owner = dns.Fqdn(owner)
	rtype := strings.ToUpper(strings.TrimSpace(r.Type))
	ttl := r.TTL
	if ttl == 0 {
		ttl = 300
	}

	var line string
	switch rtype {
	case "MX":
		target := r.Value
		if !strings.HasSuffix(target, ".") {
			target = dns.Fqdn(target)
		}
		line = fmt.Sprintf("%s %d IN MX %d %s", owner, ttl, r.Priority, target)
	case "SRV":
		target := r.Value
		if !strings.HasSuffix(target, ".") {
			target = dns.Fqdn(target)
		}
		line = fmt.Sprintf("%s %d IN SRV %d %d %d %s", owner, ttl, r.Priority, r.Weight, r.Port, target)
	case "TXT":
		val := r.Value
		if !strings.HasPrefix(val, `"`) {
			val = fmt.Sprintf("%q", val)
		}
		line = fmt.Sprintf("%s %d IN TXT %s", owner, ttl, val)
	case "CNAME", "DNAME", "NS", "PTR":
		target := r.Value
		if !strings.HasSuffix(target, ".") {
			target = dns.Fqdn(target)
		}
		line = fmt.Sprintf("%s %d IN %s %s", owner, ttl, rtype, target)
	default:
		line = fmt.Sprintf("%s %d IN %s %s", owner, ttl, rtype, r.Value)
	}

	rr, err := dns.NewRR(line)
	if err != nil {
		return nil, fmt.Errorf("parse RR %q: %w", line, err)
	}
	if rr == nil {
		return nil, fmt.Errorf("empty RR from %q", line)
	}
	return rr, nil
}

func parsePrefixes(cidrs []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		if p, err := netip.ParsePrefix(c); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func (e *Engine) ensureDNSSECKeys(ctx context.Context, z store.Zone) ([]store.DNSSECKey, error) {
	existing, err := e.store.ListDNSSECKeys(ctx, z.ID)
	if err != nil {
		return nil, err
	}
	if len(existing) > 0 {
		return existing, nil
	}
	// Generate KSK (257) + ZSK (256) using ECDSA P-256 (Algorithm 13).
	var created []store.DNSSECKey
	for _, flags := range []uint16{257, 256} {
		sk, err := generateECDSAP256Key(z.ID, z.Name, flags)
		if err != nil {
			return nil, err
		}
		if err := e.store.SaveDNSSECKey(ctx, &sk); err != nil {
			return nil, err
		}
		created = append(created, sk)
	}
	return created, nil
}

func generateECDSAP256Key(zoneID int64, zoneName string, flags uint16) (store.DNSSECKey, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return store.DNSSECKey{}, err
	}
	der, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return store.DNSSECKey{}, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})

	k := &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: dns.Fqdn(zoneName), Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags:     flags,
		Protocol:  3,
		Algorithm: dns.ECDSAP256SHA256,
	}
	// Encode uncompressed X||Y (64 bytes for P-256) per RFC 6605.
	pubBytes := make([]byte, 64)
	xBytes := priv.PublicKey.X.Bytes()
	yBytes := priv.PublicKey.Y.Bytes()
	copy(pubBytes[32-len(xBytes):32], xBytes)
	copy(pubBytes[64-len(yBytes):64], yBytes)
	k.PublicKey = encodeBase64(pubBytes)

	ds := k.ToDS(dns.SHA256)
	dsStr := ""
	if ds != nil {
		dsStr = ds.String()
	}

	return store.DNSSECKey{
		ZoneID:     zoneID,
		KeyTag:     k.KeyTag(),
		Algorithm:  dns.ECDSAP256SHA256,
		Flags:      flags,
		PrivatePEM: string(pemBytes),
		PublicKey:  k.PublicKey,
		DSRecord:   dsStr,
		Active:     true,
	}, nil
}
