package resolver

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// validationState represents RFC 4033 DNSSEC validation outcomes.
type validationState uint8

const (
	stateInsecure validationState = iota
	stateSecure
	stateBogus
)

type dnskeyCacheEntry struct {
	keys      []*dns.DNSKEY
	state     validationState
	expiresAt int64
}

type dnskeyCache struct {
	mu      sync.RWMutex
	entries map[string]dnskeyCacheEntry
}

func newDNSKEYCache() *dnskeyCache {
	return &dnskeyCache{entries: make(map[string]dnskeyCacheEntry, 128)}
}

func (c *dnskeyCache) get(zone string, now time.Time) (dnskeyCacheEntry, bool) {
	z := strings.ToLower(dns.Fqdn(zone))
	c.mu.RLock()
	e, ok := c.entries[z]
	c.mu.RUnlock()
	if !ok || e.expiresAt <= now.Unix() {
		return dnskeyCacheEntry{}, false
	}
	return e, true
}

func (c *dnskeyCache) set(zone string, keys []*dns.DNSKEY, state validationState, ttl uint32, now time.Time) {
	if ttl == 0 {
		ttl = 60
	}
	if ttl > 86400 {
		ttl = 86400
	}
	z := strings.ToLower(dns.Fqdn(zone))
	c.mu.Lock()
	if len(c.entries) >= 8192 {
		cutoff := now.Unix()
		for k, v := range c.entries {
			if v.expiresAt <= cutoff {
				delete(c.entries, k)
			}
		}
	}
	c.entries[z] = dnskeyCacheEntry{
		keys:      keys,
		state:     state,
		expiresAt: now.Unix() + int64(ttl),
	}
	c.mu.Unlock()
}

func (c *dnskeyCache) len() int {
	c.mu.RLock()
	n := len(c.entries)
	c.mu.RUnlock()
	return n
}

func (c *dnskeyCache) flush() {
	c.mu.Lock()
	c.entries = make(map[string]dnskeyCacheEntry, 128)
	c.mu.Unlock()
}

// defaultRootTrustAnchors returns the official IANA Root KSK-2017 (20326) and KSK-2024 (38696) DS records.
func defaultRootTrustAnchors() map[string][]*dns.DS {
	return map[string][]*dns.DS{
		".": {
			{
				Hdr:        dns.RR_Header{Name: ".", Rrtype: dns.TypeDS, Class: dns.ClassINET},
				KeyTag:     20326,
				Algorithm:  dns.RSASHA256,
				DigestType: dns.SHA256,
				Digest:     "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
			},
			{
				Hdr:        dns.RR_Header{Name: ".", Rrtype: dns.TypeDS, Class: dns.ClassINET},
				KeyTag:     38696,
				Algorithm:  dns.RSASHA256,
				DigestType: dns.SHA256,
				Digest:     "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16",
			},
		},
	}
}

// ValidateDNSSEC validates Answer and Authority RRSIGs in resp against the DNSSEC chain of trust
// anchored at IANA root trust anchors (or configured custom trust anchors).
// Returns false ONLY on bogus/expired/tampered DNSSEC; returns true for both Secure (sets AD=1)
// and Insecure (AD=0) responses. Never rejects unsigned Additional records (RFC 4035 §5.4).
func (r *Resolver) ValidateDNSSEC(ctx context.Context, req, resp *dns.Msg) bool {
	if resp == nil || req == nil {
		return false
	}
	if req.CheckingDisabled {
		return true
	}

	now := time.Now().UTC()
	var sigs []*dns.RRSIG
	rrsets := make(map[string][]dns.RR)

	collect := func(rrs []dns.RR) {
		for _, rr := range rrs {
			if sig, ok := rr.(*dns.RRSIG); ok {
				sigs = append(sigs, sig)
			} else {
				key := rrsetMapKey(rr.Header().Name, rr.Header().Rrtype)
				rrsets[key] = append(rrsets[key], rr)
			}
		}
	}
	// RFC 4035 §5.4: only Answer and Authority sections require signature verification.
	collect(resp.Answer)
	collect(resp.Ns)

	if len(sigs) == 0 {
		// No signatures returned: if recursive mode and a DS exists in parent chain, missing sigs are bogus;
		// for unsigned delegations (or forwarders without DO), pass through as Insecure (AD=0).
		if r.cfg.Load().Mode == "recursive" && len(req.Question) > 0 {
			qname := strings.ToLower(dns.Fqdn(req.Question[0].Name))
			if r.hasTrustAnchorFor(qname) {
				if _, st := r.validateZoneChain(ctx, qname, 0); st == stateSecure {
					// Zone is provably signed via DS chain, yet response had zero RRSIGs -> Bogus!
					return false
				}
			}
		}
		return true
	}

	allVerified := true
	anyVerified := false

	for _, sig := range sigs {
		if !sig.ValidityPeriod(now) {
			return false
		}
		rrs := rrsets[rrsetMapKey(sig.Header().Name, sig.TypeCovered)]
		if len(rrs) == 0 {
			continue
		}

		// In forwarder mode where upstream already validated (AD=1) and we are not walking root chain,
		// still verify cryptographically if DNSKEY is in-packet or cached.
		if r.cfg.Load().Mode == "forward" && resp.AuthenticatedData {
			var inlineKeys []*dns.DNSKEY
			for _, rr := range resp.Answer {
				if dk, ok := rr.(*dns.DNSKEY); ok && dk.KeyTag() == sig.KeyTag {
					inlineKeys = append(inlineKeys, dk)
				}
			}
			if len(inlineKeys) > 0 {
				if !verifyAnyKey(sig, inlineKeys, rrs) {
					return false
				}
				anyVerified = true
				continue
			}
			anyVerified = true
			continue
		}

		// Full chain-of-trust validation for signerName (walks trust anchor -> DS -> DNSKEY).
		keys, chainState := r.validateZoneChain(ctx, sig.SignerName, 0)
		switch chainState {
		case stateBogus:
			return false
		case stateInsecure:
			allVerified = false
			continue
		case stateSecure:
			if !verifyAnyKey(sig, keys, rrs) {
				return false
			}
			anyVerified = true
		}
	}

	if anyVerified && allVerified {
		resp.AuthenticatedData = true
	}
	return true
}

// validateZoneChain validates DNSKEYs for zone by walking from the closest trust anchor down via DS records.
func (r *Resolver) validateZoneChain(ctx context.Context, zone string, depth int) ([]*dns.DNSKEY, validationState) {
	if depth > 12 {
		return nil, stateBogus
	}
	z := strings.ToLower(dns.Fqdn(zone))
	now := time.Now().UTC()

	if cached, ok := r.dnskeyCache.get(z, now); ok {
		return cached.keys, cached.state
	}

	// Check if z itself has a configured trust anchor (e.g. "." or test anchor).
	if anchors := r.getTrustAnchor(z); len(anchors) > 0 {
		keys, ttl, st := r.fetchAndVerifyDNSKEYWithDS(ctx, z, anchors, now)
		r.dnskeyCache.set(z, keys, st, ttl, now)
		return keys, st
	}

	// Walk up to parent zone first.
	parent := parentZoneName(z)
	if parent == "" {
		return nil, stateInsecure
	}
	parentKeys, parentState := r.validateZoneChain(ctx, parent, depth+1)
	if parentState != stateSecure {
		r.dnskeyCache.set(z, nil, parentState, 120, now)
		return nil, parentState
	}

	// Fetch DS for z from parent and verify DS RRset against parentKeys.
	dsRecords, dsState := r.fetchAndVerifyDS(ctx, z, parent, parentKeys, now)
	if dsState != stateSecure {
		r.dnskeyCache.set(z, nil, dsState, 120, now)
		return nil, dsState
	}

	// Verify z's DNSKEY RRset against validated DS records.
	keys, ttl, st := r.fetchAndVerifyDNSKEYWithDS(ctx, z, dsRecords, now)
	r.dnskeyCache.set(z, keys, st, ttl, now)
	return keys, st
}

func (r *Resolver) fetchAndVerifyDS(
	ctx context.Context,
	childZone, parentZone string,
	parentKeys []*dns.DNSKEY,
	now time.Time,
) ([]*dns.DS, validationState) {
	resp, err := r.queryInternalDNSSEC(ctx, childZone, dns.TypeDS)
	if err != nil || resp == nil {
		return nil, stateInsecure
	}

	var dsRRset []dns.RR
	var dsRecords []*dns.DS
	var dsSigs []*dns.RRSIG
	for _, rr := range resp.Answer {
		switch v := rr.(type) {
		case *dns.DS:
			if strings.EqualFold(dns.Fqdn(v.Hdr.Name), childZone) {
				dsRRset = append(dsRRset, v)
				dsRecords = append(dsRecords, v)
			}
		case *dns.RRSIG:
			if v.TypeCovered == dns.TypeDS && strings.EqualFold(dns.Fqdn(v.SignerName), parentZone) {
				dsSigs = append(dsSigs, v)
			}
		}
	}

	if len(dsRecords) == 0 {
		// Unsigned delegation (no DS at parent).
		return nil, stateInsecure
	}
	if len(dsSigs) == 0 {
		return nil, stateBogus
	}
	for _, sig := range dsSigs {
		if sig.ValidityPeriod(now) && verifyAnyKey(sig, parentKeys, dsRRset) {
			return dsRecords, stateSecure
		}
	}
	return nil, stateBogus
}

func (r *Resolver) fetchAndVerifyDNSKEYWithDS(
	ctx context.Context,
	zone string,
	dsList []*dns.DS,
	now time.Time,
) ([]*dns.DNSKEY, uint32, validationState) {
	resp, err := r.queryInternalDNSSEC(ctx, zone, dns.TypeDNSKEY)
	if err != nil || resp == nil {
		return nil, 60, stateBogus
	}

	var keyRRset []dns.RR
	var keys []*dns.DNSKEY
	var keySigs []*dns.RRSIG
	var minTTL uint32 = 3600

	for _, rr := range resp.Answer {
		switch v := rr.(type) {
		case *dns.DNSKEY:
			if strings.EqualFold(dns.Fqdn(v.Hdr.Name), zone) {
				keyRRset = append(keyRRset, v)
				keys = append(keys, v)
				if v.Hdr.Ttl > 0 && v.Hdr.Ttl < minTTL {
					minTTL = v.Hdr.Ttl
				}
			}
		case *dns.RRSIG:
			if v.TypeCovered == dns.TypeDNSKEY && strings.EqualFold(dns.Fqdn(v.SignerName), zone) {
				keySigs = append(keySigs, v)
			}
		}
	}

	if len(keys) == 0 || len(keySigs) == 0 {
		return nil, 60, stateBogus
	}

	// Step 1: Find every DNSKEY in the RRset cryptographically matching at least one trusted DS.
	var trustedKSKs []*dns.DNSKEY
	for _, dk := range keys {
		for _, ds := range dsList {
			if dk.KeyTag() != ds.KeyTag || dk.Algorithm != ds.Algorithm {
				continue
			}
			computed := dk.ToDS(ds.DigestType)
			if computed != nil && strings.EqualFold(computed.Digest, ds.Digest) {
				trustedKSKs = append(trustedKSKs, dk)
				break
			}
		}
	}
	if len(trustedKSKs) == 0 {
		return nil, 60, stateBogus
	}

	// Step 2: Verify the full DNSKEY RRset RRSIG using one of the DS-anchored KSKs.
	for _, sig := range keySigs {
		if sig.ValidityPeriod(now) && verifyAnyKey(sig, trustedKSKs, keyRRset) {
			return keys, minTTL, stateSecure
		}
	}
	return nil, 60, stateBogus
}

func (r *Resolver) queryInternalDNSSEC(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), qtype)
	q.RecursionDesired = true
	q.SetEdns0(1232, true)

	subCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	if r.cfg.Load().Mode == "recursive" {
		return r.resolveRecursive(subCtx, q)
	}
	resp, _, err := r.forwardQuery(subCtx, q)
	return resp, err
}

func verifyAnyKey(sig *dns.RRSIG, keys []*dns.DNSKEY, rrset []dns.RR) bool {
	for _, dk := range keys {
		if dk.KeyTag() != sig.KeyTag || dk.Algorithm != sig.Algorithm {
			continue
		}
		if err := sig.Verify(dk, rrset); err == nil {
			return true
		}
	}
	return false
}

func parentZoneName(zone string) string {
	z := strings.ToLower(dns.Fqdn(zone))
	if z == "." {
		return ""
	}
	idx := strings.IndexByte(z, '.')
	if idx < 0 || idx == len(z)-1 {
		return "."
	}
	return z[idx+1:]
}

func rrsetMapKey(name string, rtype uint16) string {
	return strings.ToLower(dns.Fqdn(name)) + "|" + dns.TypeToString[rtype]
}
