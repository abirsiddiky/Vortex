package stats

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func TestQueryLogStoreDictionaryInterningAndProvenance(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "querylog.db")
	ql, err := OpenQueryLogStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}

	base := time.Now().UTC().Truncate(time.Millisecond)
	domains := []string{"ads.example.com.", "api.example.org.", "cdn.example.net."}
	clients := [][2]string{{"192.168.1.10", "laptop-1"}, {"192.168.1.20", ""}}
	upstreams := []string{"Cloudflare DoH", "packet_cache"}

	// Enqueue 600 rows (>500 batch threshold) to exercise auto batch commit + remainder flush.
	for i := 0; i < 600; i++ {
		dom := domains[i%len(domains)]
		cli := clients[i%len(clients)]
		ups := upstreams[i%len(upstreams)]
		st := StatusCached
		ruleSrc := ""
		var ruleID int64
		if i%3 == 0 {
			st = StatusBlocked
			ruleSrc = "list"
			ruleID = 42
		}
		ql.Enqueue(QueryEvent{
			Timestamp:  base.Add(time.Duration(i) * time.Millisecond),
			Domain:     dom,
			Type:       "A",
			Client:     cli[0],
			ClientID:   cli[1],
			Protocol:   "doh",
			Status:     st,
			Rcode:      "NOERROR",
			LatencyMs:  1.25,
			Upstream:   ups,
			Reason:     "blocklist",
			RuleSource: ruleSrc,
			RuleID:     ruleID,
		})
	}
	ql.Flush()

	if ql.WrittenRows() != 600 {
		t.Fatalf("expected 600 written rows, got %d", ql.WrittenRows())
	}

	// Verify dictionary interning kept lookup tables tiny (3 domains, 2 clients, 2 upstreams).
	var domCnt, cliCnt, upsCnt int
	_ = ql.db.QueryRow(`SELECT COUNT(*) FROM ql_domains`).Scan(&domCnt)
	_ = ql.db.QueryRow(`SELECT COUNT(*) FROM ql_clients`).Scan(&cliCnt)
	_ = ql.db.QueryRow(`SELECT COUNT(*) FROM ql_upstreams`).Scan(&upsCnt)
	if domCnt != 3 || cliCnt != 2 || upsCnt != 2 {
		t.Fatalf("expected interned counts (3,2,2), got domains=%d clients=%d upstreams=%d", domCnt, cliCnt, upsCnt)
	}

	if err := ql.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen from disk to prove durability & full provenance round-trip.
	ql2, err := OpenQueryLogStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ql2.Close()

	rows, err := ql2.Query(context.Background(), QueryLogFilter{Status: "blocked", Limit: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 5 {
		t.Fatalf("expected 5 blocked rows after reopen, got %d", len(rows))
	}
	if rows[0].RuleSource != "list" || rows[0].RuleID != 42 || rows[0].Protocol != "doh" {
		t.Fatalf("unexpected provenance after reopen: %+v", rows[0])
	}
}

func TestQueryLogStoreCursorPaginationAndFilters(t *testing.T) {
	ql, err := OpenQueryLogStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer ql.Close()

	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
	for i := 0; i < 25; i++ {
		qtype := "A"
		if i%2 == 0 {
			qtype = "HTTPS"
		}
		ql.Enqueue(QueryEvent{
			Timestamp: base.Add(time.Duration(i) * time.Second),
			Domain:    fmt.Sprintf("host%02d.internal.test.", i),
			Type:      qtype,
			Client:    "10.0.0.5",
			ClientID:  "workstation",
			Protocol:  "udp",
			Status:    StatusForwarded,
			Rcode:     "NOERROR",
			LatencyMs: 0.5,
			Upstream:  "Quad9 UDP",
		})
	}
	ql.Flush()
	ctx := context.Background()

	// Walk all 25 rows using keyset BeforeID cursor in pages of 10 -> 10 + 10 + 5 = 25 unique descending IDs.
	var collected []uint64
	var beforeID uint64
	for {
		page, err := ql.Query(ctx, QueryLogFilter{BeforeID: beforeID, Limit: 10})
		if err != nil {
			t.Fatal(err)
		}
		if len(page) == 0 {
			break
		}
		for _, ev := range page {
			if len(collected) > 0 && ev.ID >= collected[len(collected)-1] {
				t.Fatalf("expected strictly descending IDs across cursor pages, got %d after %d", ev.ID, collected[len(collected)-1])
			}
			collected = append(collected, ev.ID)
		}
		beforeID = page[len(page)-1].ID
	}
	if len(collected) != 25 {
		t.Fatalf("expected 25 total cursor-paginated rows, got %d", len(collected))
	}

	// Verify Since/Until window + ClientID + Type + Search filters.
	filtered, err := ql.Query(ctx, QueryLogFilter{
		Client: "workstation",
		Type:   "HTTPS",
		Search: "host1",
		Since:  base.Add(10 * time.Second),
		Until:  base.Add(16 * time.Second),
		Limit:  50,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Even seconds in [10..16] matching "host1": host10, host12, host14, host16 = 4 rows.
	if len(filtered) != 4 {
		t.Fatalf("expected 4 filtered rows (host10,12,14,16), got %d (%+v)", len(filtered), filtered)
	}
}

func TestQueryLogStoreChunkedRetentionPruning(t *testing.T) {
	ql, err := OpenQueryLogStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer ql.Close()

	now := time.Now().UTC().Truncate(time.Millisecond)
	oldBase := now.AddDate(0, 0, -10)

	// 250 old rows + 50 recent rows
	for i := 0; i < 250; i++ {
		ql.Enqueue(QueryEvent{
			Timestamp: oldBase.Add(time.Duration(i) * time.Second),
			Domain:    "old.example.com.",
			Type:      "A",
			Client:    "10.0.0.1",
			Protocol:  "udp",
			Status:    StatusCached,
			Rcode:     "NOERROR",
		})
	}
	for i := 0; i < 50; i++ {
		ql.Enqueue(QueryEvent{
			Timestamp: now.Add(-time.Duration(50-i) * time.Second),
			Domain:    "fresh.example.com.",
			Type:      "A",
			Client:    "10.0.0.1",
			Protocol:  "udp",
			Status:    StatusCached,
			Rcode:     "NOERROR",
		})
	}
	ql.Flush()

	deleted, chunks, err := ql.PruneBeforeChunked(context.Background(), now.AddDate(0, 0, -7), 100)
	if err != nil {
		t.Fatal(err)
	}
	if deleted != 250 || chunks != 3 {
		t.Fatalf("expected 250 rows deleted in 3 chunks (100+100+50), got deleted=%d chunks=%d", deleted, chunks)
	}

	remaining, err := ql.Query(context.Background(), QueryLogFilter{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 50 || remaining[0].Domain != "fresh.example.com." {
		t.Fatalf("expected 50 fresh rows remaining, got %d", len(remaining))
	}
}

func TestCollectorWithPersistentQueryLogStoreAcrossRestart(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "querylog.db")

	ql1, err := OpenQueryLogStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	c1 := New(100, 7, nil, false)
	c1.SetQueryLogStore(ql1, 7)
	c1.Record(QueryEvent{
		Timestamp:  time.Now().UTC(),
		Domain:     "persist.example.com.",
		Type:       "AAAA",
		Client:     "192.168.1.99",
		Protocol:   "dot",
		Status:     StatusBlocked,
		Rcode:      "NXDOMAIN",
		LatencyMs:  0.42,
		RuleSource: "rule",
		RuleID:     7,
	})
	c1.Close() // drains aggregator and closes querylog.db cleanly

	// Reopen with a brand-new Collector (empty in-memory ring)
	ql2, err := OpenQueryLogStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	c2 := New(100, 7, nil, false)
	c2.SetQueryLogStore(ql2, 7)
	defer c2.Close()

	rows := c2.QueryLog(QueryLogFilter{Limit: 10})
	if len(rows) != 1 || rows[0].Domain != "persist.example.com." || rows[0].RuleSource != "rule" || rows[0].RuleID != 7 {
		t.Fatalf("expected persisted query log row after restart, got %+v", rows)
	}
	// New events continue monotonically above persisted MaxID
	c2.Record(QueryEvent{
		Timestamp: time.Now().UTC().Add(time.Second),
		Domain:    "second.example.com.",
		Type:      "A",
		Client:    "192.168.1.99",
		Protocol:  "udp",
		Status:    StatusCached,
		Rcode:     "NOERROR",
	})
	rows2 := c2.QueryLog(QueryLogFilter{Limit: 10})
	if len(rows2) != 2 || rows2[0].ID <= rows2[1].ID {
		t.Fatalf("expected monotonically increasing persisted IDs across restart, got %+v", rows2)
	}
}

func BenchmarkCollectorRecordWithPersistentQueryLog(b *testing.B) {
	ql, err := OpenQueryLogStore(":memory:")
	if err != nil {
		b.Fatal(err)
	}
	c := New(10000, 7, nil, true)
	c.SetQueryLogStore(ql, 7)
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
	b.StopTimer()
}

func BenchmarkQueryLogStoreBatchCommit500(b *testing.B) {
	ql, err := OpenQueryLogStore(":memory:")
	if err != nil {
		b.Fatal(err)
	}
	defer ql.Close()

	batch := make([]QueryEvent, 500)
	base := time.Now().UTC()
	for i := range batch {
		batch[i] = QueryEvent{
			Timestamp: base.Add(time.Duration(i) * time.Millisecond),
			Domain:    fmt.Sprintf("host%d.example.com.", i%50),
			Type:      "A",
			Client:    fmt.Sprintf("10.0.0.%d", i%10),
			Protocol:  "udp",
			Status:    StatusCached,
			Rcode:     "NOERROR",
			LatencyMs: 0.12,
			Upstream:  "packet_cache",
		}
	}
	// Warm dictionary interning cache
	if err := ql.commitBatch(batch); err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if err := ql.commitBatch(batch); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
}
