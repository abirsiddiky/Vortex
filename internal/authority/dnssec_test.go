package authority

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/config"
	"github.com/vortex-dns/vortex/internal/store"
)

func verifyRRSIGsInSection(t *testing.T, eng *Engine, zoneName string, section []dns.RR) int {
	t.Helper()
	reqKey := new(dns.Msg)
	reqKey.SetQuestion(zoneName, dns.TypeDNSKEY)
	keyResp, ok := eng.Lookup(reqKey, netip.MustParseAddr("198.51.100.1"))
	if !ok {
		t.Fatalf("failed to fetch DNSKEY for %s", zoneName)
	}
	var keys []*dns.DNSKEY
	for _, rr := range keyResp.Answer {
		if dk, ok := rr.(*dns.DNSKEY); ok {
			keys = append(keys, dk)
		}
	}

	type k struct {
		name  string
		rtype uint16
	}
	rrsets := make(map[k][]dns.RR)
	var sigs []*dns.RRSIG
	for _, rr := range section {
		if s, isSig := rr.(*dns.RRSIG); isSig {
			sigs = append(sigs, s)
			continue
		}
		key := k{name: dns.Fqdn(rr.Header().Name), rtype: rr.Header().Rrtype}
		rrsets[key] = append(rrsets[key], rr)
	}

	for _, sig := range sigs {
		rrs := rrsets[k{name: dns.Fqdn(sig.Hdr.Name), rtype: sig.TypeCovered}]
		if len(rrs) == 0 {
			t.Fatalf("RRSIG covers (%s, %d) with no matching RRset in section", sig.Hdr.Name, sig.TypeCovered)
		}
		verified := false
		for _, dk := range keys {
			if dk.KeyTag() == sig.KeyTag {
				if err := sig.Verify(dk, rrs); err == nil {
					verified = true
					break
				}
			}
		}
		if !verified {
			t.Fatalf("RRSIG cryptographic verification failed for (%s, type=%d, keytag=%d)", sig.Hdr.Name, sig.TypeCovered, sig.KeyTag)
		}
	}
	return len(sigs)
}

func TestPrecomputedDNSSECIncrementalResign(t *testing.T) {
	st, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ctx := context.Background()
	cfg := config.Default().Authority
	cfg.DNSSECEnabled = true
	cfg.DNSSECProofMode = "nsec"

	z := &store.Zone{
		Name:          "inc.test.",
		Type:          "primary",
		PrimaryNS:     "ns1.inc.test.",
		AdminEmail:    "admin.inc.test.",
		DNSSECEnabled: true,
	}
	if err := st.CreateZone(ctx, z); err != nil {
		t.Fatal(err)
	}

	var rec15 store.Record
	for i := 1; i <= 30; i++ {
		r := store.Record{
			ZoneID: z.ID,
			Name:   fmt.Sprintf("h%02d.inc.test.", i),
			Type:   "A",
			TTL:    300,
			Value:  fmt.Sprintf("198.51.100.%d", i),
		}
		if err := st.CreateRecord(ctx, &r); err != nil {
			t.Fatal(err)
		}
		if i == 15 {
			rec15 = r
		}
	}

	eng := New(cfg, st, nil)
	if err := eng.Reload(ctx); err != nil {
		t.Fatal(err)
	}

	initialSigned := eng.ZoneLastSignedCount("inc.test.", "")
	if initialSigned < 60 {
		t.Fatalf("expected >= 60 initial RRSIGs for 30-record zone, got %d", initialSigned)
	}

	// Mutate 1 existing A record (same owner, same type, same NSEC chain):
	// incremental resign must sign ONLY SOA + h15 A (<= 2 ECDSA ops, not 60+!).
	rec15.Value = "198.51.100.215"
	if err := st.UpdateRecord(ctx, &rec15); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.IncrementZoneSerial(ctx, z.ID, []store.ZoneChange{
		{Action: "add", RecordName: rec15.Name, RecordType: "A", RecordTTL: 300, RecordData: rec15.Value},
	}); err != nil {
		t.Fatal(err)
	}
	mutatedSigned := eng.ZoneLastSignedCount("inc.test.", "")
	if mutatedSigned > 2 {
		t.Fatalf("expected <= 2 incremental RRSIGs (SOA + h15), got %d", mutatedSigned)
	}

	// Verify both the mutated record and an untouched record cryptographically.
	for _, host := range []string{"h15.inc.test.", "h01.inc.test."} {
		req := new(dns.Msg)
		req.SetQuestion(host, dns.TypeA)
		req.SetEdns0(1232, true)
		resp, ok := eng.Lookup(req, netip.MustParseAddr("198.51.100.99"))
		if !ok || len(resp.Answer) < 2 {
			t.Fatalf("expected signed answer for %s, got %v", host, resp)
		}
		if n := verifyRRSIGsInSection(t, eng, "inc.test.", resp.Answer); n == 0 {
			t.Fatalf("expected verified RRSIG for %s", host)
		}
	}

	// Add a brand-new owner h31.inc.test. -> only SOA + h31 A + h31 NSEC + predecessor NSEC (<= 4 signings!).
	newRec := store.Record{ZoneID: z.ID, Name: "h31.inc.test.", Type: "A", TTL: 300, Value: "198.51.100.231"}
	if err := st.CreateRecord(ctx, &newRec); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.IncrementZoneSerial(ctx, z.ID, []store.ZoneChange{
		{Action: "add", RecordName: newRec.Name, RecordType: "A", RecordTTL: 300, RecordData: newRec.Value},
	}); err != nil {
		t.Fatal(err)
	}
	addedSigned := eng.ZoneLastSignedCount("inc.test.", "")
	if addedSigned > 4 {
		t.Fatalf("expected <= 4 incremental RRSIGs when inserting new owner, got %d", addedSigned)
	}
}

func TestPrecomputedDNSSECWildcardVerification(t *testing.T) {
	st, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	z := &store.Zone{Name: "wild.test.", Type: "primary", DNSSECEnabled: true}
	_ = st.CreateZone(ctx, z)
	_ = st.CreateRecord(ctx, &store.Record{ZoneID: z.ID, Name: "*.apps.wild.test.", Type: "A", TTL: 120, Value: "203.0.113.50"})

	eng := New(config.Default().Authority, st, nil)
	if err := eng.Reload(ctx); err != nil {
		t.Fatal(err)
	}

	req := new(dns.Msg)
	req.SetQuestion("chat.apps.wild.test.", dns.TypeA)
	req.SetEdns0(1232, true)
	resp, ok := eng.Lookup(req, netip.MustParseAddr("198.51.100.1"))
	if !ok || len(resp.Answer) != 2 {
		t.Fatalf("expected wildcard A + pre-signed RRSIG, got %v", resp)
	}
	var sig *dns.RRSIG
	for _, rr := range resp.Answer {
		if s, ok := rr.(*dns.RRSIG); ok {
			sig = s
		}
	}
	if sig == nil || sig.Labels != 3 || sig.Hdr.Name != "chat.apps.wild.test." {
		t.Fatalf("invalid wildcard RRSIG metadata (RFC 4034 §3.1.3): %+v", sig)
	}
	if n := verifyRRSIGsInSection(t, eng, "wild.test.", resp.Answer); n != 1 {
		t.Fatalf("expected 1 verified wildcard RRSIG, got %d", n)
	}
	if len(resp.Ns) < 2 {
		t.Fatalf("expected wildcard non-existence NSEC proof in Authority section, got %v", resp.Ns)
	}
	verifyRRSIGsInSection(t, eng, "wild.test.", resp.Ns)
}

func TestDNSSECNSEC3ChainAndProofs(t *testing.T) {
	st, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	cfg := config.Default().Authority
	cfg.DNSSECEnabled = true
	cfg.DNSSECProofMode = "nsec3"
	cfg.DNSSECNSEC3Iterations = 0
	cfg.DNSSECNSEC3Salt = "AABB"

	z := &store.Zone{Name: "nsec3.test.", Type: "primary", DNSSECEnabled: true}
	_ = st.CreateZone(ctx, z)
	_ = st.CreateRecord(ctx, &store.Record{ZoneID: z.ID, Name: "a.nsec3.test.", Type: "A", TTL: 300, Value: "198.51.100.1"})
	_ = st.CreateRecord(ctx, &store.Record{ZoneID: z.ID, Name: "deep.sub.nsec3.test.", Type: "A", TTL: 300, Value: "198.51.100.2"})

	eng := New(cfg, st, nil)
	if err := eng.Reload(ctx); err != nil {
		t.Fatal(err)
	}

	// 1. NSEC3PARAM present at apex and signed.
	reqParam := new(dns.Msg)
	reqParam.SetQuestion("nsec3.test.", dns.TypeNSEC3PARAM)
	reqParam.SetEdns0(1232, true)
	respParam, ok := eng.Lookup(reqParam, netip.MustParseAddr("198.51.100.5"))
	if !ok || len(respParam.Answer) < 2 {
		t.Fatalf("expected signed NSEC3PARAM at apex, got %v", respParam)
	}
	param := respParam.Answer[0].(*dns.NSEC3PARAM)
	if param.Salt != "AABB" || param.Iterations != 0 {
		t.Fatalf("unexpected NSEC3PARAM: %+v", param)
	}
	verifyRRSIGsInSection(t, eng, "nsec3.test.", respParam.Answer)

	// 2. NXDOMAIN returns valid NSEC3 closest-encloser + next-closer covering proofs.
	reqNX := new(dns.Msg)
	reqNX.SetQuestion("missing.nsec3.test.", dns.TypeA)
	reqNX.SetEdns0(1232, true)
	respNX, ok := eng.Lookup(reqNX, netip.MustParseAddr("198.51.100.5"))
	if !ok || respNX.Rcode != dns.RcodeNameError {
		t.Fatalf("expected NXDOMAIN, got %v", respNX)
	}
	verifyRRSIGsInSection(t, eng, "nsec3.test.", respNX.Ns)
	var matchedCE, coveredNC bool
	for _, rr := range respNX.Ns {
		if n3, ok := rr.(*dns.NSEC3); ok {
			if n3.Match("nsec3.test.") {
				matchedCE = true
			}
			if n3.Cover("missing.nsec3.test.") {
				coveredNC = true
			}
		}
	}
	if !matchedCE || !coveredNC {
		t.Fatalf("NSEC3 NXDOMAIN proof incomplete: matchedCE=%v coveredNC=%v ns=%v", matchedCE, coveredNC, respNX.Ns)
	}

	// 3. NODATA on existing owner returns exact matching NSEC3.
	reqND := new(dns.Msg)
	reqND.SetQuestion("a.nsec3.test.", dns.TypeAAAA)
	reqND.SetEdns0(1232, true)
	respND, ok := eng.Lookup(reqND, netip.MustParseAddr("198.51.100.5"))
	if !ok || respND.Rcode != dns.RcodeSuccess || len(respND.Answer) != 0 {
		t.Fatalf("expected NODATA, got %v", respND)
	}
	verifyRRSIGsInSection(t, eng, "nsec3.test.", respND.Ns)
	foundExact := false
	for _, rr := range respND.Ns {
		if n3, ok := rr.(*dns.NSEC3); ok && n3.Match("a.nsec3.test.") {
			foundExact = true
		}
	}
	if !foundExact {
		t.Fatalf("expected exact matching NSEC3 for NODATA on a.nsec3.test., got %v", respND.Ns)
	}

	// 4. ENT NODATA (sub.nsec3.test.) returns exact matching NSEC3 with empty TypeBitMap (RFC 5155 §7.1).
	reqENT := new(dns.Msg)
	reqENT.SetQuestion("sub.nsec3.test.", dns.TypeA)
	reqENT.SetEdns0(1232, true)
	respENT, ok := eng.Lookup(reqENT, netip.MustParseAddr("198.51.100.5"))
	if !ok || respENT.Rcode != dns.RcodeSuccess || len(respENT.Answer) != 0 {
		t.Fatalf("expected ENT NODATA, got %v", respENT)
	}
	verifyRRSIGsInSection(t, eng, "nsec3.test.", respENT.Ns)
	foundENT := false
	for _, rr := range respENT.Ns {
		if n3, ok := rr.(*dns.NSEC3); ok && n3.Match("sub.nsec3.test.") && len(n3.TypeBitMap) == 0 {
			foundENT = true
		}
	}
	if !foundENT {
		t.Fatalf("expected ENT NSEC3 with empty TypeBitMap for sub.nsec3.test., got %v", respENT.Ns)
	}
}

func TestDNSSECBackgroundSignatureAutoRefresh(t *testing.T) {
	st, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	cfg := config.Default().Authority
	cfg.DNSSECEnabled = true
	cfg.DNSSECSigValidity = config.Duration{Duration: 3 * time.Hour}

	z := &store.Zone{Name: "refresh.test.", Type: "primary", DNSSECEnabled: true}
	_ = st.CreateZone(ctx, z)
	_ = st.CreateRecord(ctx, &store.Record{ZoneID: z.ID, Name: "www.refresh.test.", Type: "A", TTL: 300, Value: "198.51.100.88"})

	eng := New(cfg, st, nil)
	if err := eng.Reload(ctx); err != nil {
		t.Fatal(err)
	}

	req := new(dns.Msg)
	req.SetQuestion("www.refresh.test.", dns.TypeA)
	req.SetEdns0(1232, true)
	respBefore, _ := eng.Lookup(req, netip.MustParseAddr("198.51.100.1"))
	expBefore := respBefore.Answer[1].(*dns.RRSIG).Expiration

	// At +30m (2h30m remaining > 1/3 of 3h = 1h), no refresh should occur.
	zCount, sCount, err := eng.RefreshExpiringSignatures(ctx, time.Now().UTC().Add(30*time.Minute))
	if err != nil || zCount != 0 || sCount != 0 {
		t.Fatalf("unexpected early refresh: zones=%d sigs=%d err=%v", zCount, sCount, err)
	}

	// At +2h10m (50m remaining <= 1h final 1/3 window), refresh MUST trigger and advance RRSIG expiration!
	futureNow := time.Now().UTC().Add(2*time.Hour + 10*time.Minute)
	zCount, sCount, err = eng.RefreshExpiringSignatures(ctx, futureNow)
	if err != nil || zCount != 1 || sCount == 0 {
		t.Fatalf("expected 1 zone refreshed with >0 sigs, got zones=%d sigs=%d err=%v", zCount, sCount, err)
	}

	respAfter, _ := eng.Lookup(req, netip.MustParseAddr("198.51.100.1"))
	expAfter := respAfter.Answer[1].(*dns.RRSIG).Expiration
	if expAfter <= expBefore {
		t.Fatalf("expected refreshed RRSIG expiration > %d, got %d", expBefore, expAfter)
	}
	verifyRRSIGsInSection(t, eng, "refresh.test.", respAfter.Answer)
}

func setupSignedBenchEngine(b *testing.B, proofMode string) (*Engine, *zoneRuntime) {
	b.Helper()
	st, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = st.Close() })
	ctx := context.Background()

	cfg := config.Default().Authority
	cfg.DNSSECEnabled = true
	cfg.DNSSECProofMode = proofMode

	z := &store.Zone{Name: "bench.test.", Type: "primary", DNSSECEnabled: true}
	_ = st.CreateZone(ctx, z)
	for i := 0; i < 64; i++ {
		_ = st.CreateRecord(ctx, &store.Record{
			ZoneID: z.ID,
			Name:   fmt.Sprintf("srv-%02d.bench.test.", i),
			Type:   "A",
			TTL:    300,
			Value:  fmt.Sprintf("203.0.113.%d", i+1),
		})
	}
	eng := New(cfg, st, nil)
	if err := eng.Reload(ctx); err != nil {
		b.Fatal(err)
	}
	zr := eng.snap.Load().zonesByView[""]["bench.test."]
	return eng, zr
}

// BenchmarkAuthorityDNSSECLiveSignBaseline measures the pre-P5 cost of signing an RRset live per DO=1 query.
func BenchmarkAuthorityDNSSECLiveSignBaseline(b *testing.B) {
	_, zr := setupSignedBenchEngine(b, "nsec")
	rrs := zr.records["srv-01.bench.test."][dns.TypeA]
	key := pickSigningKey(zr.keys, dns.TypeA)

	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := signRRset(rrs, key, zr.zone.Name, 720*time.Hour); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkAuthorityDNSSECPrecomputedLookup measures P5 DO=1 authoritative lookup with zero hot-path crypto.
func BenchmarkAuthorityDNSSECPrecomputedLookup(b *testing.B) {
	eng, _ := setupSignedBenchEngine(b, "nsec")
	client := netip.MustParseAddr("198.51.100.1")

	b.ResetTimer()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		req := new(dns.Msg)
		req.SetQuestion("srv-01.bench.test.", dns.TypeA)
		req.SetEdns0(1232, true)
		for pb.Next() {
			resp, ok := eng.Lookup(req, client)
			if !ok || len(resp.Answer) < 2 {
				b.Fatal("expected pre-signed DO=1 answer")
			}
		}
	})
}

// BenchmarkAuthorityDNSSECNSEC3NXDOMAIN measures P5 DO=1 NSEC3 NXDOMAIN lookup with zero hot-path crypto.
func BenchmarkAuthorityDNSSECNSEC3NXDOMAIN(b *testing.B) {
	eng, _ := setupSignedBenchEngine(b, "nsec3")
	client := netip.MustParseAddr("198.51.100.1")

	b.ResetTimer()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		req := new(dns.Msg)
		req.SetQuestion("nonexistent.bench.test.", dns.TypeA)
		req.SetEdns0(1232, true)
		for pb.Next() {
			resp, ok := eng.Lookup(req, client)
			if !ok || resp.Rcode != dns.RcodeNameError || len(resp.Ns) < 4 {
				b.Fatal("expected pre-signed NSEC3 NXDOMAIN")
			}
		}
	})
}
