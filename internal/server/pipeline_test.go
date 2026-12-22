package server

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/authority"
	"github.com/vortex-dns/vortex/internal/cache"
	"github.com/vortex-dns/vortex/internal/config"
	"github.com/vortex-dns/vortex/internal/filter"
	"github.com/vortex-dns/vortex/internal/resolver"
	"github.com/vortex-dns/vortex/internal/security"
	"github.com/vortex-dns/vortex/internal/stats"
	"github.com/vortex-dns/vortex/internal/store"
)

func setupTestPipeline(t testing.TB) (*Pipeline, func()) {
	t.Helper()
	st, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Seed an authoritative zone
	z := &store.Zone{Name: "corp.internal.", Type: "primary", PrimaryNS: "ns1.corp.internal.", AdminEmail: "admin.corp.internal."}
	_ = st.CreateZone(ctx, z)
	_ = st.CreateRecord(ctx, &store.Record{ZoneID: z.ID, Name: "api.corp.internal.", Type: "A", TTL: 300, Value: "10.20.30.40"})

	// Start a local mock upstream
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upSrv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			m.RecursionAvailable = true
			if len(r.Question) > 0 {
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
					A:   net.ParseIP("93.184.216.34"),
				})
			}
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = upSrv.ActivateAndServe() }()

	cfg := config.Default()
	cfg.Security.RateLimitQPS = 0 // disable rate limit in pipeline benchmark/test unless explicitly testing
	cfg.Security.RRLEnabled = false
	cfg.Resolver.DNSSECValidate = false
	cfg.Resolver.Upstreams = []config.UpstreamConfig{{Address: "udp://" + pc.LocalAddr().String(), Name: "mock-up"}}

	guard := security.New(cfg.Security)
	flt := filter.New(cfg.Filter, st, nil)
	flt.LoadInMemory([]string{"ads.evil.com"}, []string{"good.ads.evil.com"}, nil, nil)

	auth := authority.New(cfg.Authority, st, nil)
	_ = auth.Reload(ctx)

	c := cache.New(cache.Options{MaxMemoryBytes: 32 * 1024 * 1024, MaxTTL: 3600, NegativeTTL: 60})
	res, err := resolver.New(cfg.Resolver, nil)
	if err != nil {
		t.Fatal(err)
	}
	col := stats.New(1000, 7, nil, false)

	pipe := NewPipeline(guard, flt, auth, c, res, col, true, 4096)
	cleanup := func() {
		_ = upSrv.Shutdown()
		_ = st.Close()
	}
	return pipe, cleanup
}

func TestPipelineOrderAndStages(t *testing.T) {
	pipe, cleanup := setupTestPipeline(t)
	defer cleanup()

	client := netip.MustParseAddr("192.168.1.10")
	ctx := context.Background()

	// 1. Blocked domain -> 0.0.0.0
	reqBlock := new(dns.Msg)
	reqBlock.SetQuestion("track.ads.evil.com.", dns.TypeA)
	resp := pipe.Process(ctx, reqBlock, client, "udp")
	if resp == nil || len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != "0.0.0.0" {
		t.Fatalf("expected 0.0.0.0 block response, got %v", resp)
	}

	// 2. Authoritative zone hit -> 10.20.30.40 (AA=1)
	reqAuth := new(dns.Msg)
	reqAuth.SetQuestion("api.corp.internal.", dns.TypeA)
	resp = pipe.Process(ctx, reqAuth, client, "udp")
	if resp == nil || !resp.Authoritative || resp.Answer[0].(*dns.A).A.String() != "10.20.30.40" {
		t.Fatalf("expected authoritative answer, got %v", resp)
	}

	// 3. First upstream resolution -> forwarded, second -> cached
	reqExt := new(dns.Msg)
	reqExt.SetQuestion("example.org.", dns.TypeA)
	resp1 := pipe.Process(ctx, reqExt, client, "udp")
	if resp1 == nil || len(resp1.Answer) != 1 || resp1.Answer[0].(*dns.A).A.String() != "93.184.216.34" {
		t.Fatalf("expected upstream answer, got %v", resp1)
	}
	resp2 := pipe.Process(ctx, reqExt, client, "udp")
	if resp2 == nil || len(resp2.Answer) != 1 {
		t.Fatalf("expected cached answer, got %v", resp2)
	}
	sum := pipe.Stats.Summary()
	if sum.Blocked != 1 || sum.Authoritative != 1 || sum.Forwarded != 1 || sum.Cached != 1 {
		t.Fatalf("unexpected pipeline stage stats: %+v", sum)
	}
}

func BenchmarkPipelineCachedHit(b *testing.B) {
	pipe, cleanup := setupTestPipeline(b)
	defer cleanup()

	client := netip.MustParseAddr("192.168.1.50")
	ctx := context.Background()

	// Warm the cache
	req := new(dns.Msg)
	req.SetQuestion("hot.example.com.", dns.TypeA)
	_ = pipe.Process(ctx, req, client, "udp")

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		q := new(dns.Msg)
		q.SetQuestion("hot.example.com.", dns.TypeA)
		for pb.Next() {
			q.Id++
			resp := pipe.Process(ctx, q, client, "udp")
			if resp == nil || len(resp.Answer) == 0 {
				b.Fatal("expected cached response")
			}
		}
	})
}

func TestPipelineWirePacketCacheAndFilterPriority(t *testing.T) {
	pipe, cleanup := setupTestPipeline(t)
	defer cleanup()

	client := netip.MustParseAddr("192.168.1.10")
	ctx := context.Background()
	dst := make([]byte, 4096)

	// 1. Authoritative zone query populates wire PacketCache on miss, then hits directly on 2nd query.
	authReq := new(dns.Msg)
	authReq.SetQuestion("api.corp.internal.", dns.TypeA)
	authReq.Id = 0x1001
	authWire, _ := authReq.Pack()

	out1, ok := pipe.ProcessWire(ctx, authWire, client, "udp", dst)
	if !ok {
		t.Fatal("first authoritative wire query failed")
	}
	authReq.SetQuestion("API.Corp.Internal.", dns.TypeA)
	authReq.Id = 0x2002
	authWire2, _ := authReq.Pack()
	out2, ok := pipe.ProcessWire(ctx, authWire2, client, "udp", dst)
	if !ok {
		t.Fatal("second authoritative wire query failed")
	}
	var parsed dns.Msg
	if err := parsed.Unpack(out2); err != nil {
		t.Fatalf("unpack out2: %v", err)
	}
	if parsed.Id != 0x2002 || parsed.Question[0].Name != "API.Corp.Internal." || !parsed.Authoritative {
		t.Fatalf("wire packet cache auth hit mismatch: id=0x%X qname=%q aa=%v out1Len=%d",
			parsed.Id, parsed.Question[0].Name, parsed.Authoritative, len(out1))
	}

	// 2. Forwarded query warms wire PacketCache, then hits on 2nd query with 0x20 preservation.
	fwdReq := new(dns.Msg)
	fwdReq.SetQuestion("example.org.", dns.TypeA)
	fwdReq.Id = 0x3003
	fwdWire, _ := fwdReq.Pack()
	if _, ok := pipe.ProcessWire(ctx, fwdWire, client, "udp", dst); !ok {
		t.Fatal("first forwarded wire query failed")
	}
	if _, ok := pipe.ProcessWire(ctx, fwdWire, client, "udp", dst); !ok {
		t.Fatal("second forwarded wire query failed")
	}
	if st := pipe.Cache.PacketCache().Stats(); st.Hits < 2 {
		t.Fatalf("expected >= 2 wire packet cache hits, got %+v", st)
	}

	// 3. Blocked domain is NEVER bypassed by PacketCache (Filter runs before cache).
	blkReq := new(dns.Msg)
	blkReq.SetQuestion("track.ads.evil.com.", dns.TypeA)
	blkReq.Id = 0x4004
	blkWire, _ := blkReq.Pack()
	blkOut, ok := pipe.ProcessWire(ctx, blkWire, client, "udp", dst)
	if !ok {
		t.Fatal("blocked wire query failed")
	}
	var blkParsed dns.Msg
	_ = blkParsed.Unpack(blkOut)
	if len(blkParsed.Answer) != 1 || blkParsed.Answer[0].(*dns.A).A.String() != "0.0.0.0" {
		t.Fatalf("expected 0.0.0.0 blocked answer, got %v", blkParsed.Answer)
	}
}

func BenchmarkPipelineWireCachedHit(b *testing.B) {
	pipe, cleanup := setupTestPipeline(b)
	defer cleanup()

	client := netip.MustParseAddr("192.168.1.50")
	ctx := context.Background()

	req := new(dns.Msg)
	req.Id = 0x1234
	req.SetQuestion("hot.example.com.", dns.TypeA)
	reqWire, _ := req.Pack()

	// Warm both RRset cache and wire PacketCache.
	warmBuf := make([]byte, 4096)
	if _, ok := pipe.ProcessWire(ctx, reqWire, client, "udp", warmBuf); !ok {
		b.Fatal("warmup failed")
	}

	b.ResetTimer()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		dst := make([]byte, 4096)
		localWire := append([]byte(nil), reqWire...)
		for pb.Next() {
			localWire[1]++
			out, ok := pipe.ProcessWire(ctx, localWire, client, "udp", dst)
			if !ok || len(out) < 12 {
				b.Fatal("expected wire packet cache hit")
			}
		}
	})
}

func BenchmarkPipelineMsgToWireCachedHit(b *testing.B) {
	pipe, cleanup := setupTestPipeline(b)
	defer cleanup()

	client := netip.MustParseAddr("192.168.1.50")
	ctx := context.Background()

	req := new(dns.Msg)
	req.Id = 0x1234
	req.SetQuestion("hot.example.com.", dns.TypeA)

	warmBuf := make([]byte, 4096)
	if _, ok := pipe.ProcessMsgToWire(ctx, req, client, "udp", warmBuf); !ok {
		b.Fatal("warmup failed")
	}

	b.ResetTimer()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		dst := make([]byte, 4096)
		q := new(dns.Msg)
		q.SetQuestion("hot.example.com.", dns.TypeA)
		for pb.Next() {
			q.Id++
			out, ok := pipe.ProcessMsgToWire(ctx, q, client, "udp", dst)
			if !ok || len(out) < 12 {
				b.Fatal("expected msg-to-wire packet cache hit")
			}
		}
	})
}

func TestPipelinePerClientCustomUpstreamsAndCacheIsolation(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Start three distinct mock UDP upstreams: global (.34), IP-client (.77), and ClientID-client (.88).
	startUp := func(ip string) (string, func()) {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv := &dns.Server{
			PacketConn: pc,
			Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
				m := new(dns.Msg)
				m.SetReply(r)
				m.RecursionAvailable = true
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
					A:   net.ParseIP(ip),
				})
				_ = w.WriteMsg(m)
			}),
		}
		go func() { _ = srv.ActivateAndServe() }()
		return pc.LocalAddr().String(), func() { _ = srv.Shutdown() }
	}

	globalAddr, stopGlobal := startUp("93.184.216.34")
	defer stopGlobal()
	ipClientAddr, stopIPClient := startUp("198.51.100.77")
	defer stopIPClient()
	idClientAddr, stopIDClient := startUp("198.51.100.88")
	defer stopIDClient()

	// Persist two client policies: one by IP and one by ClientID label (with filtering bypassed).
	if err := st.CreateClientPolicy(ctx, &store.ClientPolicy{
		Name:             "Workstation",
		Identifier:       "192.168.1.20",
		FilteringEnabled: true,
		CustomUpstreams:  []string{"udp://" + ipClientAddr},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateClientPolicy(ctx, &store.ClientPolicy{
		Name:             "Laptop DoH",
		Identifier:       "laptop-1",
		FilteringEnabled: false,
		CustomUpstreams:  []string{"udp://" + idClientAddr},
	}); err != nil {
		t.Fatal(err)
	}
	// Add a global block rule to verify ClientID bypass overrides IP policy.
	if err := st.CreateFilterRule(ctx, &store.FilterRule{
		Action:    "block",
		Pattern:   "ads.example.net",
		MatchType: "exact",
		Enabled:   true,
	}); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.Security.RateLimitQPS = 0
	cfg.Security.RRLEnabled = false
	cfg.Resolver.DNSSECValidate = false
	cfg.Resolver.Use0x20 = false
	cfg.Resolver.Upstreams = []config.UpstreamConfig{{Address: "udp://" + globalAddr, Name: "global"}}

	flt := filter.New(cfg.Filter, st, nil)
	if err := flt.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	c := cache.New(cache.Options{MaxMemoryBytes: 16 * 1024 * 1024, MaxTTL: 3600})
	res, err := resolver.New(cfg.Resolver, nil)
	if err != nil {
		t.Fatal(err)
	}
	col := stats.New(100, 7, nil, false)
	pipe := NewPipeline(security.New(cfg.Security), flt, nil, c, res, col, true, 1024)

	// Query the exact same domain via wire path from all 3 clients: cache & PacketCache MUST stay isolated!
	req := new(dns.Msg)
	req.SetQuestion("shared.example.org.", dns.TypeA)
	req.Id = 0x1111
	wire, _ := req.Pack()
	dst := make([]byte, 4096)

	checkWireIP := func(ip, clientID, wantIP string) {
		t.Helper()
		out, ok := pipe.ProcessWireForClient(ctx, wire, netip.MustParseAddr(ip), clientID, "doh", dst)
		if !ok {
			t.Fatalf("ProcessWireForClient(%s, %q) failed", ip, clientID)
		}
		var resp dns.Msg
		if err := resp.Unpack(out); err != nil {
			t.Fatalf("unpack: %v", err)
		}
		if got := resp.Answer[0].(*dns.A).A.String(); got != wantIP {
			t.Fatalf("client (%s, %q): got %s, want %s", ip, clientID, got, wantIP)
		}
	}

	// First pass (populates isolated RRset + PacketCache entries)
	checkWireIP("192.168.1.10", "", "93.184.216.34")
	checkWireIP("192.168.1.20", "", "198.51.100.77")
	// Even from 192.168.1.20, ClientID "laptop-1" takes priority over IP policy!
	checkWireIP("192.168.1.20", "laptop-1", "198.51.100.88")

	// Second pass (hits PacketCache — still isolated per custom upstream signature!)
	checkWireIP("192.168.1.10", "", "93.184.216.34")
	checkWireIP("192.168.1.20", "", "198.51.100.77")
	checkWireIP("192.168.1.20", "laptop-1", "198.51.100.88")

	if st := pipe.Cache.PacketCache().Stats(); st.Hits < 3 {
		t.Fatalf("expected >= 3 isolated wire packet cache hits, got %+v", st)
	}

	// Verify ClientID filtering bypass: "ads.example.net." is blocked for IP .20, allowed for "laptop-1".
	blkReq := new(dns.Msg)
	blkReq.SetQuestion("ads.example.net.", dns.TypeA)
	respIP := pipe.ProcessForClient(ctx, blkReq, netip.MustParseAddr("192.168.1.20"), "", "udp")
	if respIP.Answer[0].(*dns.A).A.String() != "0.0.0.0" {
		t.Fatalf("expected 0.0.0.0 block for IP .20, got %v", respIP.Answer)
	}
	respID := pipe.ProcessForClient(ctx, blkReq, netip.MustParseAddr("192.168.1.20"), "laptop-1", "doh")
	if respID.Answer[0].(*dns.A).A.String() != "198.51.100.88" {
		t.Fatalf("expected bypass + custom upstream 198.51.100.88 for laptop-1, got %v", respID.Answer)
	}

	// Verify ClientID was recorded in query log and is searchable.
	entries := col.QueryLog(stats.QueryLogFilter{Client: "laptop-1", Limit: 10})
	if len(entries) == 0 || entries[0].ClientID != "laptop-1" {
		t.Fatalf("expected query log entries tagged with client_id=laptop-1, got %+v", entries)
	}
}

func TestDoHAndSNIClientIDExtraction(t *testing.T) {
	pipe, cleanup := setupTestPipeline(t)
	defer cleanup()

	dnsCfg := config.Default().DNS
	dnsCfg.ServerName = "dns.vortex.test"
	srv := New(dnsCfg, pipe, nil)
	handler := srv.DoHHandler()

	q := new(dns.Msg)
	q.SetQuestion("example.org.", dns.TypeA)
	q.Id = 0x5555
	wire, _ := q.Pack()

	// 1. DoH path /dns-query/{ClientID}
	req1 := httptest.NewRequest(http.MethodPost, "/dns-query/My-Phone", bytes.NewReader(wire))
	req1.Header.Set("Content-Type", "application/dns-message")
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("expected 200 for /dns-query/My-Phone, got %d: %s", rec1.Code, rec1.Body.String())
	}

	// 2. DoH Host subdomain fallback (tablet-2.dns.vortex.test)
	req2 := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(wire))
	req2.Host = "tablet-2.dns.vortex.test:443"
	req2.Header.Set("Content-Type", "application/dns-message")
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 for subdomain DoH request, got %d", rec2.Code)
	}

	// 3. Invalid DoH ClientID path -> 400 Bad Request
	req3 := httptest.NewRequest(http.MethodPost, "/dns-query/bad/extra", bytes.NewReader(wire))
	req3.Header.Set("Content-Type", "application/dns-message")
	rec3 := httptest.NewRecorder()
	handler.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for malformed ClientID path, got %d", rec3.Code)
	}

	// Verify both valid ClientIDs were normalized to lowercase and recorded in stats.
	if got := pipe.Stats.QueryLog(stats.QueryLogFilter{Client: "my-phone", Limit: 5}); len(got) != 1 {
		t.Fatalf("expected 1 query logged for my-phone, got %d", len(got))
	}
	if got := pipe.Stats.QueryLog(stats.QueryLogFilter{Client: "tablet-2", Limit: 5}); len(got) != 1 {
		t.Fatalf("expected 1 query logged for tablet-2, got %d", len(got))
	}

	// 4. Direct SNI extraction checks (DoT / DoQ)
	if got := ExtractSNIClientID("Office-Mac.dns.vortex.test", "dns.vortex.test"); got != "office-mac" {
		t.Fatalf("expected office-mac, got %q", got)
	}
	if got := ExtractSNIClientID("a.b.dns.vortex.test", "dns.vortex.test"); got != "" {
		t.Fatalf("expected multi-level subdomain to be ignored, got %q", got)
	}
	if got := ExtractSNIClientID("-bad.dns.vortex.test", "dns.vortex.test"); got != "" {
		t.Fatalf("expected invalid leading-hyphen label to be ignored, got %q", got)
	}
}

func TestPipelineEDEAndFailureCacheGuard(t *testing.T) {
	ctx := context.Background()
	client := netip.MustParseAddr("192.168.1.10")

	// Start a controllable mock upstream that can toggle between healthy and SERVFAIL.
	var failUpstream atomic.Bool
	var upCalls atomic.Int64
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upSrv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			upCalls.Add(1)
			m := new(dns.Msg)
			m.SetReply(r)
			m.RecursionAvailable = true
			if failUpstream.Load() {
				m.Rcode = dns.RcodeServerFailure
				_ = w.WriteMsg(m)
				return
			}
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1},
				A:   net.ParseIP("93.184.216.34"),
			})
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = upSrv.ActivateAndServe() }()
	defer upSrv.Shutdown()

	cfg := config.Default()
	cfg.Security.RateLimitQPS = 0
	cfg.Security.RRLEnabled = false
	cfg.Resolver.DNSSECValidate = false
	cfg.Resolver.Use0x20 = false
	cfg.Resolver.Upstreams = []config.UpstreamConfig{{Address: "udp://" + pc.LocalAddr().String(), Name: "toggle-up"}}

	flt := filter.New(cfg.Filter, nil, nil)
	flt.LoadInMemory([]string{"blocked.example.com"}, nil, nil, nil)
	c := cache.New(cache.Options{
		MaxMemoryBytes: 8 * 1024 * 1024,
		MaxTTL:         3600,
		FailureTTL:     30,
		ServeStale:     true,
		StaleMaxAge:    600,
	})
	res, err := resolver.New(cfg.Resolver, nil)
	if err != nil {
		t.Fatal(err)
	}
	pipe := NewPipeline(security.New(cfg.Security), flt, nil, c, res, stats.New(100, 7, nil, false), true, 1024)

	// 1. Blocked EDNS0 query carries EDE Filtered (17); non-EDNS0 query carries no EDE.
	reqBlkEDNS := new(dns.Msg)
	reqBlkEDNS.SetQuestion("blocked.example.com.", dns.TypeA)
	reqBlkEDNS.SetEdns0(1232, false)
	respBlk := pipe.Process(ctx, reqBlkEDNS, client, "udp")
	if code, _, ok := resolver.ExtractEDE(respBlk); !ok || code != dns.ExtendedErrorCodeFiltered {
		t.Fatalf("expected EDE Filtered (17) on blocked EDNS0 query, got ok=%v code=%d", ok, code)
	}

	reqBlkPlain := new(dns.Msg)
	reqBlkPlain.SetQuestion("blocked.example.com.", dns.TypeA)
	respBlkPlain := pipe.Process(ctx, reqBlkPlain, client, "udp")
	if _, _, ok := resolver.ExtractEDE(respBlkPlain); ok {
		t.Fatal("expected no EDE on non-EDNS0 blocked query")
	}

	// 2. Upstream fails on never-cached domain -> SERVFAIL + EDE, then 2nd query hits RFC 9520 failure cache!
	failUpstream.Store(true)
	reqFail := new(dns.Msg)
	reqFail.SetQuestion("dead.example.org.", dns.TypeA)
	reqFail.SetEdns0(1232, false)
	respFail1 := pipe.Process(ctx, reqFail, client, "udp")
	if respFail1.Rcode != dns.RcodeServerFailure {
		t.Fatalf("expected SERVFAIL, got %d", respFail1.Rcode)
	}
	callsAfterFirst := upCalls.Load()
	respFail2 := pipe.Process(ctx, reqFail, client, "udp")
	if respFail2.Rcode != dns.RcodeServerFailure {
		t.Fatalf("expected cached SERVFAIL, got %d", respFail2.Rcode)
	}
	if upCalls.Load() != callsAfterFirst {
		t.Fatalf("expected RFC 9520 failure cache to prevent upstream retry (calls %d -> %d)", callsAfterFirst, upCalls.Load())
	}
	if code, _, ok := resolver.ExtractEDE(respFail2); !ok || code != dns.ExtendedErrorCodeCachedError {
		t.Fatalf("expected EDE CachedError (13) on failure cache hit, got ok=%v code=%d", ok, code)
	}
}
