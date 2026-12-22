package resolver

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/config"
)

func startMockDNSWithRcode(t *testing.T, rcode int, ip string, delay time.Duration, counter *atomic.Int64) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			if counter != nil {
				counter.Add(1)
			}
			if delay > 0 {
				time.Sleep(delay)
			}
			m := new(dns.Msg)
			m.SetReply(r)
			m.RecursionAvailable = true
			m.Rcode = rcode
			if rcode == dns.RcodeSuccess && ip != "" && len(r.Question) > 0 && r.Question[0].Qtype == dns.TypeA {
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
					A:   net.ParseIP(ip),
				})
			}
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	return pc.LocalAddr().String(), func() { _ = srv.Shutdown() }
}

func TestBootstrapResolverParallelAndCache(t *testing.T) {
	// Start a mock upstream DNS server that answers queries on 127.0.0.1:<upPort>.
	upAddr, stopUp := startMockDNSWithRcode(t, dns.RcodeSuccess, "203.0.113.55", 0, nil)
	defer stopUp()
	_, upPort, _ := net.SplitHostPort(upAddr)

	// Start two bootstrap DNS servers: one slow/failing, one fast resolving "up.vortex.test." -> 127.0.0.1.
	var bootSlowHits, bootFastHits atomic.Int64
	bootSlowAddr, stopBootSlow := startMockDNSWithRcode(t, dns.RcodeServerFailure, "", 80*time.Millisecond, &bootSlowHits)
	defer stopBootSlow()
	bootFastAddr, stopBootFast := startMockDNSWithRcode(t, dns.RcodeSuccess, "127.0.0.1", 0, &bootFastHits)
	defer stopBootFast()

	cfg := config.Default().Resolver
	cfg.Mode = "forward"
	cfg.Strategy = "failover"
	cfg.DNSSECValidate = false
	cfg.Use0x20 = false
	cfg.BootstrapDNS = []string{bootSlowAddr, bootFastAddr}
	cfg.Upstreams = []config.UpstreamConfig{
		{Address: "udp://up.vortex.test:" + upPort, Name: "named-udp"},
	}

	res, err := New(cfg, nil)
	if err != nil {
		t.Fatalf("New resolver: %v", err)
	}

	req1 := new(dns.Msg)
	req1.SetQuestion("one.example.com.", dns.TypeA)
	out1, err := res.Resolve(context.Background(), req1, netip.MustParseAddr("192.0.2.10"))
	if err != nil {
		t.Fatalf("resolve via bootstrapped upstream failed: %v", err)
	}
	if got := out1.Msg.Answer[0].(*dns.A).A.String(); got != "203.0.113.55" {
		t.Fatalf("expected 203.0.113.55, got %s", got)
	}
	hitsAfterFirst := bootFastHits.Load()
	if hitsAfterFirst == 0 {
		t.Fatal("expected bootstrap DNS server to be queried for hostname upstream")
	}

	// Second query to a different domain must hit the bootstrap TTL cache (no new bootstrap DNS queries).
	req2 := new(dns.Msg)
	req2.SetQuestion("two.example.com.", dns.TypeA)
	if _, err := res.Resolve(context.Background(), req2, netip.MustParseAddr("192.0.2.10")); err != nil {
		t.Fatalf("second resolve failed: %v", err)
	}
	if bootFastHits.Load() != hitsAfterFirst {
		t.Fatalf("expected cached bootstrap IP (hits=%d), got %d", hitsAfterFirst, bootFastHits.Load())
	}

	// Static hosts override takes precedence over DNS without touching network.
	boot := res.BootstrapResolver()
	boot.SetStaticHosts(map[string][]netip.Addr{
		"static.vortex.test": {netip.MustParseAddr("198.51.100.99")},
	})
	ips, err := boot.LookupIP(context.Background(), "STATIC.VORTEX.TEST.")
	if err != nil || len(ips) != 1 || ips[0].String() != "198.51.100.99" {
		t.Fatalf("expected static host 198.51.100.99, got ips=%v err=%v", ips, err)
	}
}

func TestConditionalDomainUpstreamsLongestSuffixAndInline(t *testing.T) {
	defAddr, stopDef := startMockDNSWithRcode(t, dns.RcodeSuccess, "198.51.100.1", 0, nil)
	defer stopDef()
	corpAddr, stopCorp := startMockDNSWithRcode(t, dns.RcodeSuccess, "10.0.0.10", 0, nil)
	defer stopCorp()
	subAddr, stopSub := startMockDNSWithRcode(t, dns.RcodeSuccess, "10.0.1.20", 0, nil)
	defer stopSub()
	unqualAddr, stopUnqual := startMockDNSWithRcode(t, dns.RcodeSuccess, "10.0.2.30", 0, nil)
	defer stopUnqual()

	cfg := config.Default().Resolver
	cfg.Mode = "forward"
	cfg.DNSSECValidate = false
	cfg.Use0x20 = false
	cfg.Upstreams = []config.UpstreamConfig{
		{Address: "udp://" + defAddr, Name: "default"},
		// AdGuard-style inline domain syntax
		{Address: "[/corp.local/lan/]udp://" + corpAddr, Name: "corp-inline"},
		{Address: "[//]udp://" + unqualAddr, Name: "unqualified-inline"},
	}
	cfg.ConditionalUpstreams = []config.ConditionalUpstreamConfig{
		{
			Domains: []string{"eng.corp.local"},
			Upstreams: []config.UpstreamConfig{
				{Address: "udp://" + subAddr, Name: "eng-sub"},
			},
			Priority: 10,
		},
	}

	res, err := New(cfg, nil)
	if err != nil {
		t.Fatalf("New resolver: %v", err)
	}

	cases := []struct {
		qname  string
		wantIP string
	}{
		{"public.example.org.", "198.51.100.1"},
		{"mail.corp.local.", "10.0.0.10"},
		{"printer.lan.", "10.0.0.10"},
		{"git.eng.corp.local.", "10.0.1.20"}, // longest suffix wins over corp.local
		{"workstation.", "10.0.2.30"},        // unqualified single-label matches [//]
	}

	for _, tc := range cases {
		req := new(dns.Msg)
		req.SetQuestion(tc.qname, dns.TypeA)
		out, err := res.Resolve(context.Background(), req, netip.MustParseAddr("192.168.1.5"))
		if err != nil {
			t.Fatalf("resolve %s: %v", tc.qname, err)
		}
		got := out.Msg.Answer[0].(*dns.A).A.String()
		if got != tc.wantIP {
			t.Fatalf("qname %s: got %s (via %s), want %s", tc.qname, got, out.Upstream, tc.wantIP)
		}
	}
}

func TestConditionalPriorityTiersAndFallback(t *testing.T) {
	defAddr, stopDef := startMockDNSWithRcode(t, dns.RcodeSuccess, "198.51.100.250", 0, nil)
	defer stopDef()
	failTier1, stopFail1 := startMockDNSWithRcode(t, dns.RcodeServerFailure, "", 0, nil)
	defer stopFail1()
	slowTier2, stopSlow2 := startMockDNSWithRcode(t, dns.RcodeSuccess, "10.20.0.1", 60*time.Millisecond, nil)
	defer stopSlow2()
	fastTier2, stopFast2 := startMockDNSWithRcode(t, dns.RcodeSuccess, "10.20.0.2", 0, nil)
	defer stopFast2()

	cfg := config.Default().Resolver
	cfg.Mode = "forward"
	cfg.DNSSECValidate = false
	cfg.Use0x20 = false
	cfg.Upstreams = []config.UpstreamConfig{{Address: "udp://" + defAddr, Name: "default"}}
	cfg.ConditionalUpstreams = []config.ConditionalUpstreamConfig{
		{
			Domains: []string{"tiered.internal"},
			Upstreams: []config.UpstreamConfig{
				{Address: "udp://" + failTier1, Name: "t1-fail", Priority: 1},
				{Address: "udp://" + slowTier2, Name: "t2-slow", Priority: 2},
				{Address: "udp://" + fastTier2, Name: "t2-fast", Priority: 2},
			},
		},
		{
			Domains: []string{"leakproof.internal"},
			Upstreams: []config.UpstreamConfig{
				{Address: "udp://" + failTier1, Name: "private-down"},
			},
			Fallback: false,
		},
		{
			Domains: []string{"soft.internal"},
			Upstreams: []config.UpstreamConfig{
				{Address: "udp://" + failTier1, Name: "soft-down"},
			},
			Fallback: true,
		},
	}

	res, err := New(cfg, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// 1. Tier 1 fails -> Tier 2 races equal-priority servers -> fastest wins.
	req := new(dns.Msg)
	req.SetQuestion("app.tiered.internal.", dns.TypeA)
	out, err := res.Resolve(context.Background(), req, netip.MustParseAddr("192.168.1.1"))
	if err != nil {
		t.Fatalf("tiered resolve failed: %v", err)
	}
	if got := out.Msg.Answer[0].(*dns.A).A.String(); got != "10.20.0.2" {
		t.Fatalf("expected fastest tier-2 answer 10.20.0.2, got %s (via %s)", got, out.Upstream)
	}

	// 2. Fallback=false must NOT leak internal domain to default upstream.
	reqNoLeak := new(dns.Msg)
	reqNoLeak.SetQuestion("secret.leakproof.internal.", dns.TypeA)
	if _, err := res.Resolve(context.Background(), reqNoLeak, netip.MustParseAddr("192.168.1.1")); err == nil {
		t.Fatal("expected error when fallback=false conditional upstream fails, but succeeded")
	}

	// 3. Fallback=true falls through to default upstream.
	reqSoft := new(dns.Msg)
	reqSoft.SetQuestion("docs.soft.internal.", dns.TypeA)
	outSoft, err := res.Resolve(context.Background(), reqSoft, netip.MustParseAddr("192.168.1.1"))
	if err != nil {
		t.Fatalf("expected soft fallback to succeed, got %v", err)
	}
	if got := outSoft.Msg.Answer[0].(*dns.A).A.String(); got != "198.51.100.250" {
		t.Fatalf("expected default fallback IP 198.51.100.250, got %s", got)
	}
}

func TestFallbackUpstreamsOnPrimaryFailure(t *testing.T) {
	primFail, stopPrim := startMockDNSWithRcode(t, dns.RcodeServerFailure, "", 0, nil)
	defer stopPrim()
	fbOK, stopFB := startMockDNSWithRcode(t, dns.RcodeSuccess, "198.51.100.77", 0, nil)
	defer stopFB()

	cfg := config.Default().Resolver
	cfg.Mode = "forward"
	cfg.DNSSECValidate = false
	cfg.Use0x20 = false
	cfg.Upstreams = []config.UpstreamConfig{{Address: "udp://" + primFail, Name: "primary-down"}}
	cfg.FallbackUpstreams = []config.UpstreamConfig{{Address: "udp://" + fbOK, Name: "backup-quad9"}}

	res, err := New(cfg, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	req := new(dns.Msg)
	req.SetQuestion("resilient.example.com.", dns.TypeA)
	out, err := res.Resolve(context.Background(), req, netip.MustParseAddr("192.168.1.5"))
	if err != nil {
		t.Fatalf("expected fallback upstream to succeed: %v", err)
	}
	if got := out.Msg.Answer[0].(*dns.A).A.String(); got != "198.51.100.77" {
		t.Fatalf("expected 198.51.100.77, got %s", got)
	}
	if !strings.HasPrefix(out.Upstream, "fallback:") {
		t.Fatalf("expected upstream prefix 'fallback:', got %q", out.Upstream)
	}
}

func TestLazyPerClientCustomUpstreams(t *testing.T) {
	globalAddr, stopGlobal := startMockDNSWithRcode(t, dns.RcodeSuccess, "198.51.100.1", 0, nil)
	defer stopGlobal()
	clientAddr, stopClient := startMockDNSWithRcode(t, dns.RcodeSuccess, "198.51.100.42", 0, nil)
	defer stopClient()

	cfg := config.Default().Resolver
	cfg.Mode = "forward"
	cfg.DNSSECValidate = false
	cfg.Use0x20 = false
	cfg.Upstreams = []config.UpstreamConfig{{Address: "udp://" + globalAddr, Name: "global"}}

	res, err := New(cfg, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if res.ClientUpstreamPoolCount() != 0 {
		t.Fatalf("expected 0 lazy client pools at startup, got %d", res.ClientUpstreamPoolCount())
	}

	req := new(dns.Msg)
	req.SetQuestion("same.example.com.", dns.TypeA)

	// Global client hits global upstream.
	outGlobal, err := res.ResolveWithOptions(context.Background(), req, ResolveOptions{
		ClientIP: netip.MustParseAddr("192.168.1.10"),
	})
	if err != nil {
		t.Fatalf("global resolve: %v", err)
	}
	if got := outGlobal.Msg.Answer[0].(*dns.A).A.String(); got != "198.51.100.1" {
		t.Fatalf("expected global IP 198.51.100.1, got %s", got)
	}
	if res.ClientUpstreamPoolCount() != 0 {
		t.Fatalf("expected 0 lazy client pools after global query, got %d", res.ClientUpstreamPoolCount())
	}

	// Custom client compiles lazily on first query and routes to its dedicated upstream.
	outCustom, err := res.ResolveWithOptions(context.Background(), req, ResolveOptions{
		ClientIP:        netip.MustParseAddr("192.168.1.20"),
		ClientID:        "vip-laptop",
		CustomUpstreams: []string{"udp://" + clientAddr},
		CustomKey:       "vip-key",
	})
	if err != nil {
		t.Fatalf("custom resolve: %v", err)
	}
	if got := outCustom.Msg.Answer[0].(*dns.A).A.String(); got != "198.51.100.42" {
		t.Fatalf("expected custom IP 198.51.100.42, got %s", got)
	}
	if res.ClientUpstreamPoolCount() != 1 {
		t.Fatalf("expected 1 lazily compiled client pool, got %d", res.ClientUpstreamPoolCount())
	}

	// Invalidation clears lazy pools cleanly.
	res.InvalidateClientUpstreams()
	if res.ClientUpstreamPoolCount() != 0 {
		t.Fatalf("expected 0 client pools after invalidation, got %d", res.ClientUpstreamPoolCount())
	}
}

func BenchmarkConditionalUpstreamLookup(b *testing.B) {
	tbl := newConditionalTable()
	dummy := &Upstream{name: "dummy"}
	domains := []string{
		"corp.local", "eng.corp.local", "dev.eng.corp.local",
		"lan", "home.arpa", "svc.cluster.local", "internal.example.net",
		"vpn.company.org", "lab.company.org", "prod.eu.company.org",
	}
	for _, d := range domains {
		tbl.add(d, 0, false, []*Upstream{dummy})
	}

	queries := []string{
		"api.v2.dev.eng.corp.local.",
		"printer.lan.",
		"www.google.com.",
		"metrics.prod.eu.company.org.",
	}

	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_, _, _ = tbl.Match(queries[i&3])
	}
}
