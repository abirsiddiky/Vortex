package stats

import (
	"context"
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vortex-dns/vortex/internal/store"
)

func TestQueryTypeProtocolRcodeBreakdowns(t *testing.T) {
	c := New(100, 7, nil, true)
	defer c.Close()

	events := []QueryEvent{
		{Domain: "a.test.", Type: "A", Protocol: "udp", Status: StatusCached, Rcode: "NOERROR", Client: "10.0.0.1", LatencyMs: 0.1},
		{Domain: "a.test.", Type: "A", Protocol: "doh", Status: StatusForwarded, Rcode: "NOERROR", Client: "10.0.0.2", LatencyMs: 2.0, Upstream: "Cloudflare DoH"},
		{Domain: "b.test.", Type: "AAAA", Protocol: "dot", Status: StatusCached, Rcode: "NOERROR", Client: "10.0.0.1", LatencyMs: 0.2},
		{Domain: "ad.test.", Type: "HTTPS", Protocol: "doq", Status: StatusBlocked, Rcode: "NXDOMAIN", Client: "10.0.0.3", LatencyMs: 0.05},
		{Domain: "bad.test.", Type: "TXT", Protocol: "tcp", Status: StatusError, Rcode: "REFUSED", Client: "10.0.0.4", LatencyMs: 0.05},
	}
	for _, ev := range events {
		c.Record(ev)
	}

	sum := c.Summary()
	if sum.TotalQueries != 5 {
		t.Fatalf("expected 5 total queries, got %d", sum.TotalQueries)
	}

	toMap := func(items []TopItem) map[string]uint64 {
		m := make(map[string]uint64, len(items))
		for _, it := range items {
			m[it.Key] = it.Count
		}
		return m
	}

	qtypes := toMap(sum.QueryTypes)
	if qtypes["A"] != 2 || qtypes["AAAA"] != 1 || qtypes["HTTPS"] != 1 || qtypes["TXT"] != 1 {
		t.Fatalf("unexpected query_types breakdown: %+v", sum.QueryTypes)
	}
	protos := toMap(sum.Protocols)
	if protos["udp"] != 1 || protos["doh"] != 1 || protos["dot"] != 1 || protos["doq"] != 1 || protos["tcp"] != 1 {
		t.Fatalf("unexpected protocols breakdown: %+v", sum.Protocols)
	}
	rcodes := toMap(sum.Rcodes)
	if rcodes["NOERROR"] != 3 || rcodes["NXDOMAIN"] != 1 || rcodes["REFUSED"] != 1 {
		t.Fatalf("unexpected rcodes breakdown: %+v", sum.Rcodes)
	}
}

func TestBoundedTopNTruncation(t *testing.T) {
	c := New(1000, 7, nil, false)
	defer c.Close()

	// 5 heavy hitters (20 hits each) + 250 one-hit random subdomains
	for i := 0; i < 5; i++ {
		dom := fmt.Sprintf("heavy%d.example.com.", i)
		for j := 0; j < 20; j++ {
			c.Record(QueryEvent{Domain: dom, Type: "A", Protocol: "udp", Status: StatusBlocked, Rcode: "NOERROR", Client: "10.0.0.1", LatencyMs: 0.1})
		}
	}
	for i := 0; i < 250; i++ {
		c.Record(QueryEvent{
			Domain:    fmt.Sprintf("rand-%d.noise.test.", i),
			Type:      "A",
			Protocol:  "udp",
			Status:    StatusBlocked,
			Rcode:     "NOERROR",
			Client:    fmt.Sprintf("10.1.%d.%d", i/250, i%250),
			LatencyMs: 0.1,
		})
	}

	c.TruncateTopMaps(100)

	c.topMu.RLock()
	domLen := len(c.topDomains)
	blkLen := len(c.topBlocked)
	cliLen := len(c.topClients)
	heavyCount := c.topDomains["heavy0.example.com."]
	c.topMu.RUnlock()

	if domLen != 100 || blkLen != 100 || cliLen != 100 {
		t.Fatalf("expected maps truncated to 100, got domains=%d blocked=%d clients=%d", domLen, blkLen, cliLen)
	}
	if heavyCount != 20 {
		t.Fatalf("expected heavy hitter count=20 preserved, got %d", heavyCount)
	}
}

func TestMultiGranularityRollups1m1h1d(t *testing.T) {
	st, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	// Verify atomic UpsertTimeSeriesRollup accumulates counts and exact query-weighted average latency.
	hourTS := time.Now().UTC().Truncate(time.Hour)
	if err := st.UpsertTimeSeriesRollup(ctx, "1h", store.TimeSeriesBucket{
		Timestamp:     hourTS,
		TotalQueries:  10,
		Blocked:       2,
		Cached:        8,
		AvgLatencyMs:  1.0,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertTimeSeriesRollup(ctx, "1h", store.TimeSeriesBucket{
		Timestamp:     hourTS,
		TotalQueries:  30,
		Blocked:       6,
		Cached:        20,
		Forwarded:     4,
		AvgLatencyMs:  5.0,
	}); err != nil {
		t.Fatal(err)
	}

	hourly, err := st.QueryTimeSeriesRollup(ctx, "1h", hourTS.Add(-time.Hour))
	if err != nil || len(hourly) != 1 {
		t.Fatalf("expected 1 hourly rollup, got %+v err=%v", hourly, err)
	}
	// Weighted average: (10*1.0 + 30*5.0) / 40 = 160/40 = 4.0ms
	if hourly[0].TotalQueries != 40 || hourly[0].Blocked != 8 || math.Abs(hourly[0].AvgLatencyMs-4.0) > 1e-6 {
		t.Fatalf("unexpected hourly rollup values: %+v", hourly[0])
	}

	// Verify Collector.FlushBucket writes 1m, 1h, and 1d rollups automatically.
	c := New(100, 30, st, false)
	defer c.Close()
	c.Record(QueryEvent{Domain: "x.test.", Type: "A", Protocol: "udp", Status: StatusCached, Rcode: "NOERROR", LatencyMs: 2.0})
	c.Record(QueryEvent{Domain: "y.test.", Type: "AAAA", Protocol: "doh", Status: StatusBlocked, Rcode: "NXDOMAIN", LatencyMs: 4.0})
	c.FlushBucket(ctx)

	b24h, err := c.History(ctx, "24h")
	if err != nil || len(b24h) != 1 || b24h[0].TotalQueries != 2 {
		t.Fatalf("expected 1m bucket for 24h window, got %+v err=%v", b24h, err)
	}
	b7d, err := c.History(ctx, "7d")
	if err != nil || len(b7d) != 1 || b7d[0].TotalQueries != 42 {
		t.Fatalf("expected folded 1h rollup (40+2=42) for 7d window, got %+v err=%v", b7d, err)
	}
	b30d, err := c.History(ctx, "30d")
	if err != nil || len(b30d) != 1 || b30d[0].TotalQueries != 2 {
		t.Fatalf("expected 1d rollup for 30d window, got %+v err=%v", b30d, err)
	}

	// Verify legacy 1m fallback aggregation when rollups table has no rows for the requested granularity.
	stLegacy, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer stLegacy.Close()
	baseHour := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	_ = stLegacy.InsertTimeSeriesBucket(ctx, store.TimeSeriesBucket{Timestamp: baseHour, TotalQueries: 10, Blocked: 1, AvgLatencyMs: 2.0})
	_ = stLegacy.InsertTimeSeriesBucket(ctx, store.TimeSeriesBucket{Timestamp: baseHour.Add(15 * time.Minute), TotalQueries: 10, Blocked: 3, AvgLatencyMs: 6.0})
	cLegacy := New(100, 30, stLegacy, false)
	defer cLegacy.Close()
	fallback7d, err := cLegacy.History(ctx, "7d")
	if err != nil || len(fallback7d) != 1 || fallback7d[0].TotalQueries != 20 || fallback7d[0].Blocked != 4 || math.Abs(fallback7d[0].AvgLatencyMs-4.0) > 1e-6 {
		t.Fatalf("expected on-the-fly 1h fallback aggregation, got %+v err=%v", fallback7d, err)
	}
}

func TestGracefulCloseAndConcurrentRecordNoPanic(t *testing.T) {
	c := New(256, 7, nil, true)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				c.Record(QueryEvent{
					Domain:    "concurrent.test.",
					Type:      "A",
					Protocol:  "udp",
					Status:    StatusCached,
					Rcode:     "NOERROR",
					Client:    fmt.Sprintf("10.0.0.%d", id),
					LatencyMs: 0.05,
				})
			}
		}(g)
	}
	// Close mid-flight to verify Record never panics on shutdown.
	time.Sleep(1 * time.Millisecond)
	c.Close()
	c.Close() // idempotent
	wg.Wait()
}

func TestRetentionCappedAt30DaysAndAutoPruned(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ql, err := OpenQueryLogStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer ql.Close()

	// Requesting 365 days must be capped at MaxRetentionDays (30).
	c := New(100, 365, st, false)
	defer c.Close()
	c.SetQueryLogStore(ql, 365)

	if c.retention != MaxRetentionDays {
		t.Fatalf("expected stats retention capped at %d, got %d", MaxRetentionDays, c.retention)
	}
	if c.qlRetentionDays != MaxRetentionDays {
		t.Fatalf("expected querylog retention capped at %d, got %d", MaxRetentionDays, c.qlRetentionDays)
	}

	now := time.Now().UTC()
	oldTs := now.AddDate(0, 0, -35)
	recentTs := now.AddDate(0, 0, -5)

	// Insert an old (35d) and recent (5d) time-series rollup + query log row.
	if err := st.UpsertTimeSeriesRollup(ctx, "1d", store.TimeSeriesBucket{Timestamp: oldTs.Truncate(24 * time.Hour), TotalQueries: 10}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertTimeSeriesRollup(ctx, "1d", store.TimeSeriesBucket{Timestamp: recentTs.Truncate(24 * time.Hour), TotalQueries: 20}); err != nil {
		t.Fatal(err)
	}
	ql.Enqueue(QueryEvent{Timestamp: oldTs, Domain: "old.example.com.", Type: "A", Client: "10.0.0.1", Protocol: "udp", Status: StatusCached, Rcode: "NOERROR"})
	ql.Enqueue(QueryEvent{Timestamp: recentTs, Domain: "recent.example.com.", Type: "A", Client: "10.0.0.1", Protocol: "udp", Status: StatusCached, Rcode: "NOERROR"})
	ql.Flush()

	c.PruneExpired(ctx)

	rollups, err := st.QueryTimeSeriesRollup(ctx, "1d", now.AddDate(-2, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	if len(rollups) != 1 || rollups[0].TotalQueries != 20 {
		t.Fatalf("expected only recent rollup to remain after 30d prune, got %+v", rollups)
	}

	rows, err := ql.Query(ctx, QueryLogFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Domain != "recent.example.com." {
		t.Fatalf("expected only recent querylog row to remain after 30d prune, got %+v", rows)
	}
}

func TestUptimeUsesMonotonicClock(t *testing.T) {
	c := New(64, 7, nil, false)
	defer c.Close()

	// Verify startedAt retained Go's monotonic clock reading (time.Now() without .UTC()).
	// Go formats monotonic times with "m=+" in String().
	if !strings.Contains(c.startedAt.String(), "m=+") {
		t.Fatalf("expected startedAt to preserve monotonic clock reading, got %q", c.startedAt.String())
	}
	if sum := c.Summary(); sum.System.UptimeSeconds < 0 {
		t.Fatalf("expected non-negative uptime, got %d", sum.System.UptimeSeconds)
	}
}

func BenchmarkCollectorRecordWithPrometheus(b *testing.B) {
	c := New(10000, 7, nil, true)
	defer c.Close()
	ev := QueryEvent{
		Timestamp: time.Now().UTC(),
		Domain:    "www.example.com.",
		Type:      "A",
		Client:    "192.168.1.10",
		Protocol:  "udp",
		Status:    StatusCached,
		Rcode:     "NOERROR",
		LatencyMs: 0.08,
		Upstream:  "packet_cache",
	}
	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		c.Record(ev)
	}
}

func BenchmarkCollectorRecordParallelWithPrometheus(b *testing.B) {
	c := New(10000, 7, nil, true)
	defer c.Close()
	ev := QueryEvent{
		Timestamp: time.Now().UTC(),
		Domain:    "www.example.com.",
		Type:      "A",
		Client:    "192.168.1.10",
		Protocol:  "udp",
		Status:    StatusCached,
		Rcode:     "NOERROR",
		LatencyMs: 0.08,
		Upstream:  "packet_cache",
	}
	b.ResetTimer()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			c.Record(ev)
		}
	})
}
