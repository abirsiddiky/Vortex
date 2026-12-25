package server

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/cache"
	"github.com/vortex-dns/vortex/internal/config"
	"github.com/vortex-dns/vortex/internal/filter"
	"github.com/vortex-dns/vortex/internal/resolver"
	"github.com/vortex-dns/vortex/internal/stats"
	"github.com/vortex-dns/vortex/internal/store"
)

func TestBugC_FailOpenFilterLoadingMarksQueriesThenBlocksAfterSwap(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	bl := store.Blocklist{
		Name:    "ads",
		URL:     "https://example.invalid/ads.txt",
		Format:  "hosts",
		Enabled: true,
		Content: "0.0.0.0 ads.blocked.example\n",
	}
	if err := st.CreateBlocklist(ctx, &bl); err != nil {
		t.Fatal(err)
	}

	upAddr, _, _, stopUp := startCaseEchoUpstream(t, false, false)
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

	// Engine starts BEFORE Reload has completed (simulating fast listener bind at startup).
	flt := filter.New(config.FilterConfig{Enabled: true, BlockMode: "zero_ip"}, st, nil)
	c := cache.New(cache.Options{MaxMemoryBytes: 4 * 1024 * 1024})
	col := stats.New(100, 7, nil, false)
	defer col.Close()

	pipe := NewPipeline(nil, flt, nil, c, res, col, true, 64)

	// 1. Before filter index finishes loading, DNS must answer immediately (fail-open)
	// and tag the query log entry with Reason == "filter-loading".
	req := new(dns.Msg)
	req.SetQuestion("ads.blocked.example.", dns.TypeA)
	req.RecursionDesired = true
	resp := pipe.Process(ctx, req, netip.MustParseAddr("127.0.0.1"), "udp")
	if resp == nil || resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("expected immediate fail-open NOERROR while filter is loading, got %+v", resp)
	}
	if len(resp.Answer) == 0 {
		t.Fatalf("expected forwarded upstream answer while filter is loading")
	}

	// Wait briefly for async stats aggregator to record the event.
	time.Sleep(25 * time.Millisecond)
	logs := col.QueryLog(stats.QueryLogFilter{Limit: 10})
	if len(logs) == 0 {
		t.Fatalf("expected query log entry")
	}
	if logs[0].Reason != "filter-loading" {
		t.Fatalf("expected query log reason %q during fail-open startup, got %q", "filter-loading", logs[0].Reason)
	}

	// 2. Once background Reload finishes, filter swaps atomically and immediately blocks the domain.
	if err := flt.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	resp2 := pipe.Process(ctx, req, netip.MustParseAddr("127.0.0.1"), "udp")
	if resp2 == nil {
		t.Fatal("expected blocked response after filter loaded")
	}
	// zero_ip block mode returns 0.0.0.0
	if len(resp2.Answer) != 1 {
		t.Fatalf("expected 1 zero_ip A answer after filter loaded, got %+v", resp2.Answer)
	}
	if a, ok := resp2.Answer[0].(*dns.A); !ok || a.A.String() != "0.0.0.0" {
		t.Fatalf("expected 0.0.0.0 blocked IP after filter loaded, got %+v", resp2.Answer[0])
	}
}
