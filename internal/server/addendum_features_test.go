package server

import (
	"bytes"
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/cache"
	"github.com/vortex-dns/vortex/internal/config"
	"github.com/vortex-dns/vortex/internal/filter"
	"github.com/vortex-dns/vortex/internal/netutil"
	"github.com/vortex-dns/vortex/internal/resolver"
	"github.com/vortex-dns/vortex/internal/stats"
	"github.com/vortex-dns/vortex/internal/store"
)

func TestAAAAPolicyGlobalAndPerClientOverride(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Client 10.0.0.10 explicitly overrides AAAA policy to "pass" even when global is "always-filter".
	pol := store.ClientPolicy{
		Name:             "ipv6-dev",
		Identifier:       "10.0.0.10/32",
		FilteringEnabled: true,
		AAAAPolicy:       "pass",
	}
	if err := st.CreateClientPolicy(ctx, &pol); err != nil {
		t.Fatal(err)
	}

	flt := filter.New(config.FilterConfig{Enabled: true, BlockMode: "zero_ip"}, st, nil)
	if err := flt.Reload(ctx); err != nil {
		t.Fatal(err)
	}

	upAddr, upCount, _, stopUp := startCaseEchoUpstream(t, false, false)
	defer stopUp()

	rcfg := config.Default().Resolver
	rcfg.Mode = "forward"
	rcfg.Strategy = "fastest"
	rcfg.DNSSECValidate = false
	rcfg.Upstreams = []config.UpstreamConfig{{Name: "up", Address: "udp://" + upAddr}}
	res, err := resolver.New(rcfg, nil)
	if err != nil {
		t.Fatal(err)
	}

	outbound := netutil.NewOutboundDialer(netutil.IPv6Auto)
	c := cache.New(cache.Options{MaxMemoryBytes: 4 * 1024 * 1024})
	pipe := NewPipeline(nil, flt, nil, c, res, nil, true, 64)
	pipe.SetOutboundDialer(outbound)

	aaaaReq := func() *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion("ipv6.example.com.", dns.TypeAAAA)
		m.RecursionDesired = true
		return m
	}

	// 1. Global always-filter: regular client gets empty NOERROR without hitting upstream.
	pipe.SetAAAAPolicy("always-filter")
	resp := pipe.Process(ctx, aaaaReq(), netip.MustParseAddr("10.0.0.99"), "udp")
	if resp == nil || resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 0 {
		t.Fatalf("expected empty NOERROR for always-filter AAAA, got %+v", resp)
	}
	if upCount.Load() != 0 {
		t.Fatalf("expected 0 upstream queries when AAAA filtered, got %d", upCount.Load())
	}

	// 2. Per-client override "pass": 10.0.0.10 bypasses global always-filter and reaches upstream!
	respOverride := pipe.Process(ctx, aaaaReq(), netip.MustParseAddr("10.0.0.10"), "udp")
	if respOverride == nil || respOverride.Rcode != dns.RcodeSuccess {
		t.Fatalf("expected NOERROR for per-client pass override, got %+v", respOverride)
	}
	if upCount.Load() != 1 {
		t.Fatalf("expected per-client override to reach upstream (count=1), got %d", upCount.Load())
	}

	// 3. filter-when-ipv6-down: passes while IPv6 is healthy, filters once IPv6 is marked down!
	c.Flush()
	pipe.SetAAAAPolicy("filter-when-ipv6-down")
	_ = pipe.Process(ctx, aaaaReq(), netip.MustParseAddr("10.0.0.99"), "udp")
	if upCount.Load() != 2 {
		t.Fatalf("expected AAAA to pass while IPv6 is up (count=2), got %d", upCount.Load())
	}

	outbound.SetIPv6Mode(netutil.IPv6Disable)
	respDown := pipe.Process(ctx, aaaaReq(), netip.MustParseAddr("10.0.0.99"), "udp")
	if respDown == nil || respDown.Rcode != dns.RcodeSuccess || len(respDown.Answer) != 0 {
		t.Fatalf("expected empty NOERROR when IPv6 is down, got %+v", respDown)
	}
	if upCount.Load() != 2 {
		t.Fatalf("expected no upstream query once IPv6 marked down (count still 2), got %d", upCount.Load())
	}
}

func TestFailedQueryVisibilityLogsAndCounts(t *testing.T) {
	ctx := context.Background()
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))

	col := stats.New(100, 7, nil, false)
	defer col.Close()

	// Unreachable upstream forces immediate failure / SERVFAIL.
	rcfg := config.Default().Resolver
	rcfg.Mode = "forward"
	rcfg.Strategy = "fastest"
	rcfg.Timeout = config.Duration{Duration: 150 * time.Millisecond}
	rcfg.DNSSECValidate = false
	rcfg.Upstreams = []config.UpstreamConfig{{Name: "dead", Address: "udp://127.0.0.1:1"}}
	res, err := resolver.New(rcfg, nil)
	if err != nil {
		t.Fatal(err)
	}

	pipe := NewPipeline(nil, nil, nil, nil, res, col, false, 64)
	pipe.SetLogger(logger)

	req := new(dns.Msg)
	req.SetQuestion("fail.example.invalid.", dns.TypeA)
	req.RecursionDesired = true
	resp := pipe.Process(ctx, req, netip.MustParseAddr("192.168.1.44"), "udp")
	if resp == nil || resp.Rcode != dns.RcodeServerFailure {
		t.Fatalf("expected SERVFAIL, got %+v", resp)
	}

	sum := col.Summary()
	if sum.Failures.ServFail < 1 {
		t.Fatalf("expected ServFail counter >= 1, got %+v", sum.Failures)
	}
	logs := logBuf.String()
	if !strings.Contains(logs, "dns query failed") || !strings.Contains(logs, "fail.example.invalid.") || !strings.Contains(logs, "192.168.1.44") {
		t.Fatalf("expected structured INFO log for failed query, got: %s", logs)
	}
}
