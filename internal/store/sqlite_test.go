package store

import (
	"context"
	"testing"
	"time"
)

func TestSQLiteStoreCRUD(t *testing.T) {
	s, err := OpenSQLite(":memory:", 1)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer s.Close()

	ctx := context.Background()

	// Zone CRUD
	z := &Zone{
		Name:          "example.com.",
		Type:          "primary",
		PrimaryNS:     "ns1.example.com.",
		AdminEmail:    "hostmaster.example.com.",
		AllowTransfer: []string{"10.0.0.0/8"},
		DNSSECEnabled: true,
	}
	if err := s.CreateZone(ctx, z); err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	if z.ID == 0 || z.Serial == 0 {
		t.Fatalf("expected non-zero ID and Serial, got %+v", z)
	}

	// Duplicate zone rejected
	if err := s.CreateZone(ctx, &Zone{Name: "example.com.", Type: "primary"}); err != ErrConflict {
		t.Fatalf("expected ErrConflict, got %v", err)
	}

	// Record CRUD
	rec := &Record{
		ZoneID: z.ID,
		Name:   "www.example.com.",
		Type:   "A",
		TTL:    600,
		Value:  "203.0.113.10",
	}
	if err := s.CreateRecord(ctx, rec); err != nil {
		t.Fatalf("CreateRecord: %v", err)
	}
	recs, err := s.ListRecords(ctx, z.ID)
	if err != nil || len(recs) != 1 || recs[0].Value != "203.0.113.10" {
		t.Fatalf("ListRecords mismatch: %+v err=%v", recs, err)
	}

	// Blocklist & rules
	bl := &Blocklist{Name: "test", URL: "https://example.invalid/hosts", Format: "hosts", Enabled: true}
	if err := s.CreateBlocklist(ctx, bl); err != nil {
		t.Fatalf("CreateBlocklist: %v", err)
	}
	rule := &FilterRule{Action: "block", Pattern: "ads.example.com", MatchType: "exact", Enabled: true}
	if err := s.CreateFilterRule(ctx, rule); err != nil {
		t.Fatalf("CreateFilterRule: %v", err)
	}

	// TimeSeries
	now := time.Now().UTC().Truncate(time.Minute)
	if err := s.InsertTimeSeriesBucket(ctx, TimeSeriesBucket{
		Timestamp:    now,
		TotalQueries: 500,
		Blocked:      100,
		Cached:       300,
		Forwarded:    100,
		AvgLatencyMs: 1.4,
	}); err != nil {
		t.Fatalf("InsertTimeSeriesBucket: %v", err)
	}
	ts, err := s.QueryTimeSeries(ctx, now.Add(-time.Hour))
	if err != nil || len(ts) != 1 || ts[0].TotalQueries != 500 {
		t.Fatalf("QueryTimeSeries mismatch: %+v err=%v", ts, err)
	}
}
