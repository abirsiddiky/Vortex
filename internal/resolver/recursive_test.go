package resolver

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/config"
)

func TestNSCacheAndDecayingSpeedTable(t *testing.T) {
	now := time.Now()
	c := NewNSCache(128)
	c.StoreParentDelegation("example.com.", []string{"ns1.example.com."}, map[string][]string{
		"ns1.example.com.": {"198.51.100.1:53"},
	}, 300, now)
	c.StoreChildNS("example.com.", []string{"ns2.example.com."}, map[string][]string{
		"ns2.example.com.": {"198.51.100.2:53"},
	}, 300, now)

	z, del, ok := c.LookupDeepest("a.b.c.example.com.", now)
	if !ok || z != "example.com." {
		t.Fatalf("expected deepest zone example.com., got ok=%v z=%q", ok, z)
	}
	if len(del.ParentNS) != 1 || del.ParentNS[0] != "ns1.example.com." {
		t.Fatalf("expected ParentNS preserved, got %v", del.ParentNS)
	}
	if len(del.ChildNS) != 1 || del.ChildNS[0] != "ns2.example.com." {
		t.Fatalf("expected ChildNS stored, got %v", del.ChildNS)
	}

	// DecayingSpeedTable: fast server beats slow server, and penalized server decays over time.
	st := NewDecayingSpeedTable(60.0)
	st.Submit("1.1.1.1:53", 5*time.Millisecond, now)
	st.Submit("2.2.2.2:53", 90*time.Millisecond, now)
	st.Penalize("3.3.3.3:53", now)

	ranked := st.RankServers([]string{"3.3.3.3:53", "2.2.2.2:53", "1.1.1.1:53"}, now)
	if ranked[0] != "1.1.1.1:53" || ranked[2] != "3.3.3.3:53" {
		t.Fatalf("unexpected ranking: %v", ranked)
	}

	// After 5 minutes (5 * tau), penalized server's decayed RTT should drop well below 50ms.
	later := now.Add(5 * time.Minute)
	decayed := st.Get("3.3.3.3:53", later)
	if decayed > 10_000 { // < 10ms after exp(-5) * 1000ms (~6.7ms)
		t.Fatalf("expected exponential decay of penalized RTT, got %.1f us", decayed)
	}
}

func TestThrottleTableInvariants(t *testing.T) {
	now := time.Now()
	th := NewThrottleTable(3, 30*time.Second)

	// 1. Root servers must NEVER be throttled.
	for i := 0; i < 10; i++ {
		th.RecordFailure("198.41.0.4:53", ".", dns.TypeNS, ThrottleTimeout, true, false, now)
	}
	if th.IsThrottled("198.41.0.4:53", ".", dns.TypeNS, true, now) {
		t.Fatal("root server must never be throttled")
	}

	// 2. Sole forwarder must NEVER be throttled on SERVFAIL.
	for i := 0; i < 5; i++ {
		th.RecordFailure("9.9.9.9:53", "broken.test.", dns.TypeA, ThrottleServFail, false, true, now)
	}
	if th.IsThrottled("9.9.9.9:53", "broken.test.", dns.TypeA, false, now) {
		t.Fatal("sole forwarder must never be throttled on SERVFAIL")
	}

	// 3. Regular authoritative IP triggers ServerDown after 3 timeouts, cleared by ClearIP.
	for i := 0; i < 3; i++ {
		th.RecordFailure("203.0.113.9:53", "a.test.", dns.TypeA, ThrottleTimeout, false, false, now)
	}
	if !th.IsThrottled("203.0.113.9:53", "other.test.", dns.TypeAAAA, false, now) {
		t.Fatal("expected ServerDown throttle across all queries after 3 timeouts")
	}
	th.ClearIP("203.0.113.9:53")
	if th.IsThrottled("203.0.113.9:53", "other.test.", dns.TypeAAAA, false, now) {
		t.Fatal("expected ClearIP to lift ServerDown throttle")
	}
}

func TestBailiwickSanitizationAndQNAMEMinCoalescing(t *testing.T) {
	resp := new(dns.Msg)
	resp.SetQuestion("www.evil.test.", dns.TypeA)
	resp.Answer = []dns.RR{
		&dns.A{Hdr: dns.RR_Header{Name: "www.evil.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("198.51.100.10")},
		// Out-of-bailiwick poison record!
		&dns.A{Hdr: dns.RR_Header{Name: "google.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("6.6.6.6")},
		// Wildcard-synthesized DNAME (RFC 6672 §3.3)!
		&dns.DNAME{Hdr: dns.RR_Header{Name: "*.evil.test.", Rrtype: dns.TypeDNAME, Class: dns.ClassINET, Ttl: 60}, Target: "victim.org."},
	}
	resp.Ns = []dns.RR{
		// Self DS from child zone must be ignored
		&dns.DS{Hdr: dns.RR_Header{Name: "evil.test.", Rrtype: dns.TypeDS, Class: dns.ClassINET, Ttl: 60}, KeyTag: 1, Algorithm: 13, DigestType: 2, Digest: "AA"},
	}

	sanitizeRecursiveResponse(resp, "evil.test.", dns.ClassINET)
	if len(resp.Answer) != 1 || resp.Answer[0].Header().Name != "www.evil.test." {
		t.Fatalf("bailiwick sanitization failed, got Answer=%v", resp.Answer)
	}
	if len(resp.Ns) != 0 {
		t.Fatalf("expected child-zone self DS stripped, got Ns=%v", resp.Ns)
	}

	// RFC 9156 §2.3 underscore label coalescing: _443._tcp.svc.example.com -> skips _tcp & _443
	labels := dns.SplitDomainName("_443._tcp.svc.example.com.")
	idx := skipUnderscoreLabels(labels, 1) // index 1 is "_tcp"
	if idx != 0 {
		t.Fatalf("expected underscore coalescing to reach index 0, got %d", idx)
	}
	// After 3 hops, step jumps by 3 labels
	deep := dns.SplitDomainName("a.b.c.d.e.f.g.com.")
	next := advanceMinLabelIdx(deep, 6, 3)
	if next != 3 {
		t.Fatalf("expected +3 label step after 3 hops (6 -> 3), got %d", next)
	}
}

func TestRecursiveNSCacheAndParentNSFallback(t *testing.T) {
	var rootHits, leafHits atomic.Int64
	rootAddr, stopRoot := startMockDNSUpstream(t, 0, "198.51.100.99", &rootHits)
	defer stopRoot()
	leafAddr, stopLeaf := startMockDNSUpstream(t, 0, "203.0.113.42", &leafHits)
	defer stopLeaf()

	cfg := config.Default().Resolver
	cfg.Mode = "recursive"
	cfg.DNSSECValidate = false
	cfg.Use0x20 = true
	cfg.Timeout = config.Duration{Duration: 300 * time.Millisecond}

	res, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	res.SetRootHints([]string{rootAddr})

	// Seed NSCache: ParentNS points to healthy leafAddr, ChildNS points to dead port (unreachable).
	now := time.Now()
	res.nsCache.StoreParentDelegation("leaf.test.", []string{"ns-parent.leaf.test."}, map[string][]string{
		"ns-parent.leaf.test.": {leafAddr},
	}, 300, now)
	res.nsCache.StoreChildNS("leaf.test.", []string{"ns-child.leaf.test."}, map[string][]string{
		"ns-child.leaf.test.": {"127.0.0.1:1"},
	}, 300, now)

	req := new(dns.Msg)
	req.SetQuestion("app.leaf.test.", dns.TypeA)
	out, err := res.Resolve(context.Background(), req, netip.MustParseAddr("192.0.2.5"))
	if err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}
	if rootHits.Load() != 0 {
		t.Fatalf("expected 0 root queries when NSCache holds leaf.test., got %d", rootHits.Load())
	}
	if leafHits.Load() == 0 {
		t.Fatal("expected fallback to saved ParentNS (leafAddr)")
	}
	if len(out.Msg.Answer) != 1 || out.Msg.Answer[0].(*dns.A).A.String() != "203.0.113.42" {
		t.Fatalf("unexpected answer: %v", out.Msg.Answer)
	}
}

type signedZoneKeys struct {
	kskPriv *ecdsa.PrivateKey
	ksk     *dns.DNSKEY
	zskPriv *ecdsa.PrivateKey
	zsk     *dns.DNSKEY
	ds      *dns.DS
}

func makeSignedZoneKeys(t *testing.T, zone string) signedZoneKeys {
	t.Helper()
	gen := func(flags uint16) (*ecdsa.PrivateKey, *dns.DNSKEY) {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub := make([]byte, 64)
		xb := priv.PublicKey.X.Bytes()
		yb := priv.PublicKey.Y.Bytes()
		copy(pub[32-len(xb):32], xb)
		copy(pub[64-len(yb):64], yb)
		dk := &dns.DNSKEY{
			Hdr:       dns.RR_Header{Name: zone, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
			Flags:     flags,
			Protocol:  3,
			Algorithm: dns.ECDSAP256SHA256,
			PublicKey: base64.StdEncoding.EncodeToString(pub),
		}
		return priv, dk
	}
	kskPriv, ksk := gen(257)
	zskPriv, zsk := gen(256)
	return signedZoneKeys{
		kskPriv: kskPriv,
		ksk:     ksk,
		zskPriv: zskPriv,
		zsk:     zsk,
		ds:      ksk.ToDS(dns.SHA256),
	}
}

func signTestRRset(t *testing.T, rrs []dns.RR, priv *ecdsa.PrivateKey, dk *dns.DNSKEY, signer string) *dns.RRSIG {
	t.Helper()
	now := time.Now().UTC()
	sig := &dns.RRSIG{
		Hdr:         dns.RR_Header{Name: rrs[0].Header().Name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 300},
		TypeCovered: rrs[0].Header().Rrtype,
		Algorithm:   dk.Algorithm,
		Labels:      uint8(dns.CountLabel(rrs[0].Header().Name)),
		OrigTtl:     rrs[0].Header().Ttl,
		Expiration:  uint32(now.Add(24 * time.Hour).Unix()),
		Inception:   uint32(now.Add(-5 * time.Minute).Unix()),
		KeyTag:      dk.KeyTag(),
		SignerName:  signer,
	}
	if err := sig.Sign(priv, rrs); err != nil {
		t.Fatal(err)
	}
	return sig
}

func TestDNSSECChainOfTrustValidBogusAndInsecure(t *testing.T) {
	testKeys := makeSignedZoneKeys(t, "test.")
	childKeys := makeSignedZoneKeys(t, "secure.test.")

	var tamperAnswer atomic.Bool

	pc2, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv2 := &dns.Server{
		PacketConn: pc2,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			m.Authoritative = true
			q := r.Question[0]
			qname := strings.ToLower(q.Name)

			switch {
			case qname == "test." && q.Qtype == dns.TypeDNSKEY:
				rrs := []dns.RR{testKeys.ksk, testKeys.zsk}
				m.Answer = append(m.Answer, rrs...)
				m.Answer = append(m.Answer, signTestRRset(t, rrs, testKeys.kskPriv, testKeys.ksk, "test."))
			case qname == "secure.test." && q.Qtype == dns.TypeDS:
				rrs := []dns.RR{childKeys.ds}
				m.Answer = append(m.Answer, rrs...)
				m.Answer = append(m.Answer, signTestRRset(t, rrs, testKeys.zskPriv, testKeys.zsk, "test."))
			case qname == "secure.test." && q.Qtype == dns.TypeDNSKEY:
				rrs := []dns.RR{childKeys.ksk, childKeys.zsk}
				m.Answer = append(m.Answer, rrs...)
				m.Answer = append(m.Answer, signTestRRset(t, rrs, childKeys.kskPriv, childKeys.ksk, "secure.test."))
			case qname == "www.secure.test." && q.Qtype == dns.TypeA:
				a := &dns.A{
					Hdr: dns.RR_Header{Name: "www.secure.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
					A:   net.ParseIP("203.0.113.7"),
				}
				sig := signTestRRset(t, []dns.RR{a}, childKeys.zskPriv, childKeys.zsk, "secure.test.")
				if tamperAnswer.Load() {
					a.A = net.ParseIP("203.0.113.99")
				}
				m.Answer = append(m.Answer, a, sig)
			case qname == "unsigned.test." && q.Qtype == dns.TypeDS:
				m.Rcode = dns.RcodeSuccess
			case qname == "www.unsigned.test." && q.Qtype == dns.TypeA:
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: "www.unsigned.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
					A:   net.ParseIP("198.51.100.8"),
				})
			}
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = srv2.ActivateAndServe() }()
	defer srv2.Shutdown()

	cfg := config.Default().Resolver
	cfg.Mode = "recursive"
	cfg.DNSSECValidate = true
	cfg.QNAMEMinimization = false
	cfg.Use0x20 = false

	res, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	res.SetRootHints([]string{pc2.LocalAddr().String()})
	res.SetTrustAnchors(map[string][]*dns.DS{
		"test.": {testKeys.ds},
	})

	// 1. Valid chain: test. (TA) -> DS -> secure.test. (DNSKEY) -> www.secure.test. (A+RRSIG) => AD=1!
	reqValid := new(dns.Msg)
	reqValid.SetQuestion("www.secure.test.", dns.TypeA)
	reqValid.SetEdns0(1232, true)
	outValid, err := res.Resolve(context.Background(), reqValid, netip.MustParseAddr("192.0.2.1"))
	if err != nil || outValid.Msg.Rcode != dns.RcodeSuccess || !outValid.Msg.AuthenticatedData {
		t.Fatalf("expected validated AD=1 response, got err=%v rcode=%d ad=%v", err, outValid.Msg.Rcode, outValid.Msg.AuthenticatedData)
	}

	// 2. Tampered RRSIG => Bogus => SERVFAIL!
	tamperAnswer.Store(true)
	reqBogus := new(dns.Msg)
	reqBogus.SetQuestion("www.secure.test.", dns.TypeA)
	reqBogus.SetEdns0(1232, true)
	outBogus, err := res.Resolve(context.Background(), reqBogus, netip.MustParseAddr("192.0.2.1"))
	if err != nil || outBogus.Msg.Rcode != dns.RcodeServerFailure {
		t.Fatalf("expected SERVFAIL on tampered RRSIG, got err=%v rcode=%d", err, outBogus.Msg.Rcode)
	}

	// 3. Unsigned delegation (no DS at test.) => Insecure => NOERROR with AD=0!
	tamperAnswer.Store(false)
	reqUnsigned := new(dns.Msg)
	reqUnsigned.SetQuestion("www.unsigned.test.", dns.TypeA)
	reqUnsigned.SetEdns0(1232, true)
	outUnsigned, err := res.Resolve(context.Background(), reqUnsigned, netip.MustParseAddr("192.0.2.1"))
	if err != nil || outUnsigned.Msg.Rcode != dns.RcodeSuccess || outUnsigned.Msg.AuthenticatedData {
		t.Fatalf("expected Insecure NOERROR (AD=0), got err=%v rcode=%d ad=%v", err, outUnsigned.Msg.Rcode, outUnsigned.Msg.AuthenticatedData)
	}
}

func TestRecursiveDSRoutesToParentWhenChildCached(t *testing.T) {
	// Separate parent ("test.") and child ("secure.test.") servers:
	// child NEVER holds its own DS record (RFC 4035 §3.1.4.1).
	parentKeys := makeSignedZoneKeys(t, "test.")
	childKeys := makeSignedZoneKeys(t, "secure.test.")

	childPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	childAddr := childPC.LocalAddr().String()

	var childGotDS atomic.Int32
	childSrv := &dns.Server{
		PacketConn: childPC,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			m.Authoritative = true
			q := r.Question[0]
			qname := strings.ToLower(q.Name)
			switch {
			case qname == "secure.test." && q.Qtype == dns.TypeDS:
				// Child does NOT hold DS for itself; return empty NODATA and record the bug if hit.
				childGotDS.Add(1)
			case qname == "secure.test." && q.Qtype == dns.TypeDNSKEY:
				rrs := []dns.RR{childKeys.ksk, childKeys.zsk}
				m.Answer = append(m.Answer, rrs...)
				m.Answer = append(m.Answer, signTestRRset(t, rrs, childKeys.kskPriv, childKeys.ksk, "secure.test."))
			case qname == "www.secure.test." && q.Qtype == dns.TypeA:
				a := &dns.A{
					Hdr: dns.RR_Header{Name: "www.secure.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
					A:   net.ParseIP("203.0.113.42"),
				}
				m.Answer = append(m.Answer, a, signTestRRset(t, []dns.RR{a}, childKeys.zskPriv, childKeys.zsk, "secure.test."))
			}
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = childSrv.ActivateAndServe() }()
	defer childSrv.Shutdown()

	parentPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	parentAddr := parentPC.LocalAddr().String()
	parentSrv := &dns.Server{
		PacketConn: parentPC,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			q := r.Question[0]
			qname := strings.ToLower(q.Name)
			switch {
			case qname == "test." && q.Qtype == dns.TypeDNSKEY:
				m.Authoritative = true
				rrs := []dns.RR{parentKeys.ksk, parentKeys.zsk}
				m.Answer = append(m.Answer, rrs...)
				m.Answer = append(m.Answer, signTestRRset(t, rrs, parentKeys.kskPriv, parentKeys.ksk, "test."))
			case qname == "secure.test." && q.Qtype == dns.TypeDS:
				m.Authoritative = true
				rrs := []dns.RR{childKeys.ds}
				m.Answer = append(m.Answer, rrs...)
				m.Answer = append(m.Answer, signTestRRset(t, rrs, parentKeys.zskPriv, parentKeys.zsk, "test."))
			default:
				// Referral to child server for secure.test.
				m.Authoritative = false
				m.Ns = append(m.Ns, &dns.NS{
					Hdr: dns.RR_Header{Name: "secure.test.", Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 300},
					Ns:  "ns1.secure.test.",
				})
				m.Extra = append(m.Extra, &dns.A{
					Hdr: dns.RR_Header{Name: "ns1.secure.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
					A:   net.ParseIP("127.0.0.1"),
				})
			}
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = parentSrv.ActivateAndServe() }()
	defer parentSrv.Shutdown()

	cfg := config.Default().Resolver
	cfg.Mode = "recursive"
	cfg.DNSSECValidate = true
	cfg.QNAMEMinimization = false
	cfg.Use0x20 = false
	res, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	res.SetRootHints([]string{parentAddr})
	res.SetTrustAnchors(map[string][]*dns.DS{"test.": {parentKeys.ds}})
	// Pre-populate nsCache with both parent ("test.") and child ("secure.test.") delegations!
	now := time.Now()
	res.nsCache.StoreParentDelegation("test.", []string{"ns1.test."}, map[string][]string{"ns1.test.": {parentAddr}}, 300, now)
	res.nsCache.StoreParentDelegation("secure.test.", []string{"ns1.secure.test."}, map[string][]string{"ns1.secure.test.": {childAddr}}, 300, now)

	req := new(dns.Msg)
	req.SetQuestion("www.secure.test.", dns.TypeA)
	req.SetEdns0(1232, true)
	out, err := res.Resolve(context.Background(), req, netip.MustParseAddr("192.0.2.1"))
	if err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}
	if childGotDS.Load() != 0 {
		t.Fatalf("RFC 4035 §3.1.4.1 violation: DS query was sent to child zone %d time(s)", childGotDS.Load())
	}
	if out.Msg.Rcode != dns.RcodeSuccess || !out.Msg.AuthenticatedData {
		t.Fatalf("expected validated AD=1 response via parent DS, got rcode=%d ad=%v", out.Msg.Rcode, out.Msg.AuthenticatedData)
	}
}

func BenchmarkNSCacheLookupDeepest(b *testing.B) {
	now := time.Now()
	c := NewNSCache(16384)
	c.StoreParentDelegation("com.", []string{"a.gtld-servers.net."}, map[string][]string{"a.gtld-servers.net.": {"192.5.6.30:53"}}, 3600, now)
	c.StoreParentDelegation("example.com.", []string{"ns1.example.com."}, map[string][]string{"ns1.example.com.": {"198.51.100.1:53"}}, 3600, now)

	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_, _, ok := c.LookupDeepest("api.v2.prod.example.com.", now)
		if !ok {
			b.Fatal("expected hit")
		}
	}
}

func BenchmarkDecayingSpeedRank(b *testing.B) {
	now := time.Now()
	st := NewDecayingSpeedTable(60.0)
	addrs := []string{"198.51.100.1:53", "198.51.100.2:53", "198.51.100.3:53", "198.51.100.4:53"}
	for i, a := range addrs {
		st.Submit(a, time.Duration((i+1)*10)*time.Millisecond, now)
	}
	later := now.Add(15 * time.Second)
	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = st.RankServers(addrs, later)
	}
}
