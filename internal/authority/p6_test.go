package authority

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/config"
	"github.com/vortex-dns/vortex/internal/store"
)

func TestRFC4592WildcardsAndENTCompliance(t *testing.T) {
	st, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	z := &store.Zone{Name: "rfc4592.test.", Type: "primary", DNSSECEnabled: true}
	_ = st.CreateZone(ctx, z)
	_ = st.CreateRecord(ctx, &store.Record{ZoneID: z.ID, Name: "*.rfc4592.test.", Type: "TXT", TTL: 300, Value: "wild"})
	_ = st.CreateRecord(ctx, &store.Record{ZoneID: z.ID, Name: "a.b.rfc4592.test.", Type: "A", TTL: 300, Value: "198.51.100.1"})
	_ = st.CreateRecord(ctx, &store.Record{ZoneID: z.ID, Name: "a.*.sub.rfc4592.test.", Type: "A", TTL: 300, Value: "198.51.100.2"})

	eng := New(config.Default().Authority, st, nil)
	if err := eng.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	client := netip.MustParseAddr("198.51.100.10")

	// 1. Direct unmatched child of apex matches *.rfc4592.test.
	reqWild := new(dns.Msg)
	reqWild.SetQuestion("foo.rfc4592.test.", dns.TypeTXT)
	respWild, ok := eng.Lookup(reqWild, client)
	if !ok || respWild.Rcode != dns.RcodeSuccess || len(respWild.Answer) != 1 {
		t.Fatalf("expected wildcard match for foo.rfc4592.test., got %v", respWild)
	}

	// 2. Empty Non-Terminal b.rfc4592.test. MUST return NOERROR NODATA (NOT match *.rfc4592.test.!).
	reqENT := new(dns.Msg)
	reqENT.SetQuestion("b.rfc4592.test.", dns.TypeTXT)
	respENT, ok := eng.Lookup(reqENT, client)
	if !ok || respENT.Rcode != dns.RcodeSuccess || len(respENT.Answer) != 0 {
		t.Fatalf("RFC 4592 ENT violation: b.rfc4592.test. expected NOERROR NODATA, got rcode=%d ans=%v", respENT.Rcode, respENT.Answer)
	}

	// 3. Sibling beneath ENT (x.b.rfc4592.test. and y.x.b.rfc4592.test.) MUST return NXDOMAIN (closest encloser is b, NOT apex!).
	for _, name := range []string{"x.b.rfc4592.test.", "y.x.b.rfc4592.test."} {
		req := new(dns.Msg)
		req.SetQuestion(name, dns.TypeTXT)
		resp, ok := eng.Lookup(req, client)
		if !ok || resp.Rcode != dns.RcodeNameError || len(resp.Answer) != 0 {
			t.Fatalf("RFC 4592 wildcard-past-ENT violation for %s: expected NXDOMAIN, got rcode=%d ans=%v", name, resp.Rcode, resp.Answer)
		}
	}

	// 4. Literal wildcard query "*.rfc4592.test." matches exact owner directly.
	reqLit := new(dns.Msg)
	reqLit.SetQuestion("*.rfc4592.test.", dns.TypeTXT)
	respLit, ok := eng.Lookup(reqLit, client)
	if !ok || len(respLit.Answer) != 1 || respLit.Answer[0].Header().Name != "*.rfc4592.test." {
		t.Fatalf("expected exact literal wildcard match, got %v", respLit)
	}

	// 5. "*.sub.rfc4592.test." is an ENT (because a.*.sub.rfc4592.test. exists) -> NODATA; x.*.sub -> NXDOMAIN.
	reqWildENT := new(dns.Msg)
	reqWildENT.SetQuestion("*.sub.rfc4592.test.", dns.TypeA)
	respWildENT, _ := eng.Lookup(reqWildENT, client)
	if respWildENT.Rcode != dns.RcodeSuccess || len(respWildENT.Answer) != 0 {
		t.Fatalf("expected NODATA for ENT *.sub.rfc4592.test., got rcode=%d ans=%v", respWildENT.Rcode, respWildENT.Answer)
	}
	reqUnderWildENT := new(dns.Msg)
	reqUnderWildENT.SetQuestion("x.*.sub.rfc4592.test.", dns.TypeA)
	respUnderWildENT, _ := eng.Lookup(reqUnderWildENT, client)
	if respUnderWildENT.Rcode != dns.RcodeNameError {
		t.Fatalf("expected NXDOMAIN for x.*.sub.rfc4592.test., got rcode=%d", respUnderWildENT.Rcode)
	}
}

func TestDualPointerZoneCutsDelegationGlueAndDS(t *testing.T) {
	st, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	parent := &store.Zone{Name: "parent.test.", Type: "primary", DNSSECEnabled: true}
	_ = st.CreateZone(ctx, parent)
	// Signed delegation sub.parent.test. with NS, in-bailiwick glue, occluded non-glue, and DS.
	_ = st.CreateRecord(ctx, &store.Record{ZoneID: parent.ID, Name: "sub.parent.test.", Type: "NS", TTL: 300, Value: "ns1.sub.parent.test."})
	_ = st.CreateRecord(ctx, &store.Record{ZoneID: parent.ID, Name: "ns1.sub.parent.test.", Type: "A", TTL: 300, Value: "198.51.100.53"})
	_ = st.CreateRecord(ctx, &store.Record{ZoneID: parent.ID, Name: "secret.sub.parent.test.", Type: "A", TTL: 300, Value: "198.51.100.99"})
	_ = st.CreateRecord(ctx, &store.Record{ZoneID: parent.ID, Name: "sub.parent.test.", Type: "DS", TTL: 300, Value: "12345 13 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"})
	// Insecure delegation (no DS).
	_ = st.CreateRecord(ctx, &store.Record{ZoneID: parent.ID, Name: "unsec.parent.test.", Type: "NS", TTL: 300, Value: "ns1.unsec.parent.test."})
	_ = st.CreateRecord(ctx, &store.Record{ZoneID: parent.ID, Name: "ns1.unsec.parent.test.", Type: "A", TTL: 300, Value: "198.51.100.54"})

	eng := New(config.Default().Authority, st, nil)
	if err := eng.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	client := netip.MustParseAddr("198.51.100.1")

	// 1. Referral for www.sub.parent.test. (AA=0, NS + DS + RRSIG(DS) in Authority, glue in Additional).
	reqRef := new(dns.Msg)
	reqRef.SetQuestion("www.sub.parent.test.", dns.TypeA)
	reqRef.SetEdns0(1232, true)
	respRef, ok := eng.Lookup(reqRef, client)
	if !ok || respRef.Authoritative || respRef.Rcode != dns.RcodeSuccess || len(respRef.Answer) != 0 {
		t.Fatalf("expected non-authoritative referral, got aa=%v rcode=%d ans=%v", respRef.Authoritative, respRef.Rcode, respRef.Answer)
	}
	var hasNS, hasDS, hasDSSig, hasGlue bool
	for _, rr := range respRef.Ns {
		switch v := rr.(type) {
		case *dns.NS:
			hasNS = true
		case *dns.DS:
			hasDS = true
		case *dns.RRSIG:
			if v.TypeCovered == dns.TypeDS {
				hasDSSig = true
			}
		}
	}
	for _, rr := range respRef.Extra {
		if a, ok := rr.(*dns.A); ok && a.A.String() == "198.51.100.53" {
			hasGlue = true
		}
	}
	if !hasNS || !hasDS || !hasDSSig || !hasGlue {
		t.Fatalf("incomplete signed referral: ns=%v ds=%v dsSig=%v glue=%v", hasNS, hasDS, hasDSSig, hasGlue)
	}
	verifyRRSIGsInSection(t, eng, "parent.test.", respRef.Ns)

	// 2. Occluded record beneath cut MUST return referral, NOT authoritative answer!
	reqOcc := new(dns.Msg)
	reqOcc.SetQuestion("secret.sub.parent.test.", dns.TypeA)
	respOcc, ok := eng.Lookup(reqOcc, client)
	if !ok || respOcc.Authoritative || len(respOcc.Answer) != 0 || len(respOcc.Ns) == 0 {
		t.Fatalf("occluded record leaked as authoritative: aa=%v ans=%v", respOcc.Authoritative, respOcc.Answer)
	}

	// 3. Insecure delegation referral with DO=1 includes pre-signed NSEC proving no DS.
	reqUnsec := new(dns.Msg)
	reqUnsec.SetQuestion("host.unsec.parent.test.", dns.TypeA)
	reqUnsec.SetEdns0(1232, true)
	respUnsec, _ := eng.Lookup(reqUnsec, client)
	if respUnsec.Authoritative || len(respUnsec.Ns) < 3 {
		t.Fatalf("expected insecure referral with NS + NSEC + RRSIG(NSEC), got aa=%v ns=%v", respUnsec.Authoritative, respUnsec.Ns)
	}
	verifyRRSIGsInSection(t, eng, "parent.test.", respUnsec.Ns)

	// 4. Dual-pointer test: now ALSO host the child zone sub.parent.test. on the same server!
	child := &store.Zone{Name: "sub.parent.test.", Type: "primary", DNSSECEnabled: false}
	_ = st.CreateZone(ctx, child)
	_ = st.CreateRecord(ctx, &store.Record{ZoneID: child.ID, Name: "www.sub.parent.test.", Type: "A", TTL: 300, Value: "203.0.113.7"})
	if err := eng.Reload(ctx); err != nil {
		t.Fatal(err)
	}

	// Child zone answers www.sub.parent.test. A authoritatively (AA=1).
	reqChildA := new(dns.Msg)
	reqChildA.SetQuestion("www.sub.parent.test.", dns.TypeA)
	respChildA, ok := eng.Lookup(reqChildA, client)
	if !ok || !respChildA.Authoritative || len(respChildA.Answer) != 1 || respChildA.Answer[0].(*dns.A).A.String() != "203.0.113.7" {
		t.Fatalf("expected authoritative child A=203.0.113.7, got aa=%v ans=%v", respChildA.Authoritative, respChildA.Answer)
	}

	// RFC 4035 §3.1.4.1 dual-pointer rule: DS query for sub.parent.test. MUST be answered by PARENT zone (AA=1 + parent RRSIG)!
	reqDS := new(dns.Msg)
	reqDS.SetQuestion("sub.parent.test.", dns.TypeDS)
	reqDS.SetEdns0(1232, true)
	respDS, ok := eng.Lookup(reqDS, client)
	if !ok || !respDS.Authoritative || len(respDS.Answer) < 2 {
		t.Fatalf("expected parent-side authoritative DS + RRSIG, got aa=%v ans=%v", respDS.Authoritative, respDS.Answer)
	}
	verifyRRSIGsInSection(t, eng, "parent.test.", respDS.Answer)
}

func TestRFC6672DNAMESynthesisAndYXDOMAIN(t *testing.T) {
	st, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	z := &store.Zone{Name: "dname.test.", Type: "primary", DNSSECEnabled: true}
	_ = st.CreateZone(ctx, z)
	_ = st.CreateRecord(ctx, &store.Record{ZoneID: z.ID, Name: "old.dname.test.", Type: "DNAME", TTL: 300, Value: "new.dname.test."})
	_ = st.CreateRecord(ctx, &store.Record{ZoneID: z.ID, Name: "www.new.dname.test.", Type: "A", TTL: 300, Value: "198.51.100.42"})
	_ = st.CreateRecord(ctx, &store.Record{ZoneID: z.ID, Name: "long.dname.test.", Type: "DNAME", TTL: 300, Value: strings.Repeat("a", 50) + "." + strings.Repeat("b", 50) + "." + strings.Repeat("c", 50) + ".target.test."})

	eng := New(config.Default().Authority, st, nil)
	if err := eng.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	client := netip.MustParseAddr("198.51.100.1")

	// 1. Subdomain query synthesizes CNAME and chases in-zone target (with valid DNAME + A RRSIGs; CNAME unsigned per RFC 6672 §5.3).
	req := new(dns.Msg)
	req.SetQuestion("www.old.dname.test.", dns.TypeA)
	req.SetEdns0(1232, true)
	resp, ok := eng.Lookup(req, client)
	if !ok || resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("DNAME query failed: ok=%v rcode=%d", ok, resp.Rcode)
	}
	var gotDNAME, gotSynthCNAME, gotA bool
	for _, rr := range resp.Answer {
		switch v := rr.(type) {
		case *dns.DNAME:
			gotDNAME = v.Target == "new.dname.test."
		case *dns.CNAME:
			gotSynthCNAME = v.Hdr.Name == "www.old.dname.test." && v.Target == "www.new.dname.test."
		case *dns.A:
			gotA = v.Hdr.Name == "www.new.dname.test." && v.A.String() == "198.51.100.42"
		}
	}
	if !gotDNAME || !gotSynthCNAME || !gotA {
		t.Fatalf("incomplete DNAME synthesis: dname=%v cname=%v a=%v ans=%v", gotDNAME, gotSynthCNAME, gotA, resp.Answer)
	}
	verifyRRSIGsInSection(t, eng, "dname.test.", resp.Answer)

	// 2. Exact query for DNAME owner itself does NOT synthesize CNAME (RFC 6672 §3.2).
	reqExact := new(dns.Msg)
	reqExact.SetQuestion("old.dname.test.", dns.TypeDNAME)
	respExact, _ := eng.Lookup(reqExact, client)
	if len(respExact.Answer) != 1 {
		t.Fatalf("expected direct DNAME answer without CNAME synthesis, got %v", respExact.Answer)
	}

	// 3. Synthesized name > 255 wire octets MUST return YXDOMAIN (RFC 6672 §3.2).
	tooLongQName := strings.Repeat("x", 50) + "." + strings.Repeat("y", 50) + ".long.dname.test."
	reqYX := new(dns.Msg)
	reqYX.SetQuestion(tooLongQName, dns.TypeA)
	respYX, ok := eng.Lookup(reqYX, client)
	if !ok || respYX.Rcode != dns.RcodeYXDomain {
		t.Fatalf("expected YXDOMAIN for >255B DNAME synthesis, got rcode=%d ans=%v", respYX.Rcode, respYX.Answer)
	}
}

func TestApexANAMEAndALIASFlattening(t *testing.T) {
	st, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	z := &store.Zone{Name: "aname.test.", Type: "primary", DNSSECEnabled: true}
	_ = st.CreateZone(ctx, z)
	_ = st.CreateRecord(ctx, &store.Record{ZoneID: z.ID, Name: "aname.test.", Type: "ANAME", TTL: 120, Value: "target.cdn.external."})
	_ = st.CreateRecord(ctx, &store.Record{ZoneID: z.ID, Name: "alias.aname.test.", Type: "ALIAS", TTL: 120, Value: "internal.aname.test."})
	_ = st.CreateRecord(ctx, &store.Record{ZoneID: z.ID, Name: "internal.aname.test.", Type: "A", TTL: 300, Value: "10.1.2.3"})

	eng := New(config.Default().Authority, st, nil)
	var extCalls atomic.Int64
	eng.SetANAMEResolver(func(ctx context.Context, target string, qtype uint16, clientIP netip.Addr) ([]dns.RR, uint32, error) {
		extCalls.Add(1)
		if target == "target.cdn.external." && qtype == dns.TypeA {
			return []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: target, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 45},
				A:   net.ParseIP("203.0.113.200"),
			}}, 45, nil
		}
		return nil, 0, nil
	})
	if err := eng.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	client := netip.MustParseAddr("198.51.100.1")

	// 1. Apex ANAME resolves external target, rewrites owner to apex, clamps TTL to 45, and signs on DO=1.
	reqApex := new(dns.Msg)
	reqApex.SetQuestion("aname.test.", dns.TypeA)
	reqApex.SetEdns0(1232, true)
	respApex, ok := eng.Lookup(reqApex, client)
	if !ok || !respApex.Authoritative || len(respApex.Answer) < 2 {
		t.Fatalf("expected flattened + signed apex ANAME answer, got %v", respApex)
	}
	aRR := respApex.Answer[0].(*dns.A)
	if aRR.Hdr.Name != "aname.test." || aRR.A.String() != "203.0.113.200" || aRR.Hdr.Ttl != 45 {
		t.Fatalf("unexpected flattened apex A record: %+v", aRR)
	}
	verifyRRSIGsInSection(t, eng, "aname.test.", respApex.Answer)

	// Second query must hit internal ANAME cache (extCalls stays 1).
	_, _ = eng.Lookup(reqApex, client)
	if extCalls.Load() != 1 {
		t.Fatalf("expected ANAME cache reuse (1 external call), got %d", extCalls.Load())
	}

	// 2. Local in-zone ALIAS resolves without external callback.
	reqLocal := new(dns.Msg)
	reqLocal.SetQuestion("alias.aname.test.", dns.TypeA)
	respLocal, ok := eng.Lookup(reqLocal, client)
	if !ok || len(respLocal.Answer) != 1 || respLocal.Answer[0].(*dns.A).A.String() != "10.1.2.3" {
		t.Fatalf("expected local ALIAS answer 10.1.2.3, got %v", respLocal)
	}
	if extCalls.Load() != 1 {
		t.Fatalf("local ALIAS should not invoke external resolver, got %d calls", extCalls.Load())
	}
}

func BenchmarkAuthorityRFC4592Lookup(b *testing.B) {
	st, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	z := &store.Zone{Name: "rfc4592.bench.", Type: "primary", DNSSECEnabled: false}
	_ = st.CreateZone(ctx, z)
	_ = st.CreateRecord(ctx, &store.Record{ZoneID: z.ID, Name: "*.rfc4592.bench.", Type: "A", TTL: 300, Value: "198.51.100.1"})
	_ = st.CreateRecord(ctx, &store.Record{ZoneID: z.ID, Name: "a.b.c.rfc4592.bench.", Type: "A", TTL: 300, Value: "198.51.100.2"})
	_ = st.CreateRecord(ctx, &store.Record{ZoneID: z.ID, Name: "sub.rfc4592.bench.", Type: "NS", TTL: 300, Value: "ns1.sub.rfc4592.bench."})
	_ = st.CreateRecord(ctx, &store.Record{ZoneID: z.ID, Name: "ns1.sub.rfc4592.bench.", Type: "A", TTL: 300, Value: "198.51.100.53"})

	eng := New(config.Default().Authority, st, nil)
	if err := eng.Reload(ctx); err != nil {
		b.Fatal(err)
	}
	client := netip.MustParseAddr("198.51.100.9")

	b.ResetTimer()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		req := new(dns.Msg)
		req.SetQuestion("x.b.c.rfc4592.bench.", dns.TypeA)
		for pb.Next() {
			resp, ok := eng.Lookup(req, client)
			if !ok || resp.Rcode != dns.RcodeNameError {
				b.Fatal("expected NXDOMAIN beneath ENT")
			}
		}
	})
}
