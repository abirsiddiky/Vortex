package stats

import (
	"testing"
	"time"
)

func TestCollectorRingBufferAndSummary(t *testing.T) {
	c := New(5, 7, nil, true)
	sub, unsub := c.Subscribe()
	defer unsub()

	for i := 0; i < 8; i++ {
		status := StatusCached
		if i%2 == 0 {
			status = StatusBlocked
		}
		c.Record(QueryEvent{
			Timestamp: time.Now().UTC(),
			Domain:    "ads.example.com.",
			Type:      "A",
			Client:    "10.0.0.1",
			Protocol:  "udp",
			Status:    status,
			Rcode:     "NOERROR",
			LatencyMs: 0.25,
		})
	}

	// Ring buffer capacity is 5
	logs := c.QueryLog(QueryLogFilter{Limit: 10})
	if len(logs) != 5 {
		t.Fatalf("expected 5 ring entries, got %d", len(logs))
	}
	if logs[0].ID != 8 {
		t.Fatalf("expected newest entry ID=8 first, got %d", logs[0].ID)
	}

	sum := c.Summary()
	if sum.TotalQueries != 8 || sum.Blocked != 4 || sum.Cached != 4 {
		t.Fatalf("unexpected summary: %+v", sum)
	}

	// Verify realtime subscriber received event
	select {
	case ev := <-sub:
		if ev.Domain != "ads.example.com." {
			t.Fatalf("unexpected sub event: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for subscriber event")
	}
}

func BenchmarkCollectorRecord(b *testing.B) {
	c := New(10000, 7, nil, false)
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

func BenchmarkCollectorRecordParallel(b *testing.B) {
	c := New(10000, 7, nil, false)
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
