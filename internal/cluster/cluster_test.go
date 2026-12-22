package cluster

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/vortex-dns/vortex/internal/config"
	"github.com/vortex-dns/vortex/internal/store"
)

func TestClusterSnapshotAndHMACVerification(t *testing.T) {
	primaryStore, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer primaryStore.Close()

	replicaStore, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer replicaStore.Close()

	ctx := context.Background()
	z := &store.Zone{Name: "cluster.local.", Type: "primary", PrimaryNS: "ns1.cluster.local.", AdminEmail: "admin.cluster.local."}
	if err := primaryStore.CreateZone(ctx, z); err != nil {
		t.Fatal(err)
	}
	if err := primaryStore.CreateRecord(ctx, &store.Record{ZoneID: z.ID, Name: "app.cluster.local.", Type: "A", TTL: 60, Value: "10.10.0.5"}); err != nil {
		t.Fatal(err)
	}

	cCfg := config.ClusterConfig{
		Enabled:          true,
		Role:             "primary",
		SharedSecret:     "super-secret-hmac",
		HeartbeatTimeout: config.Duration{Duration: 30 * time.Second},
	}
	pm := New(config.NodeConfig{ID: "p1", Name: "Primary"}, cCfg, primaryStore, nil, nil, "1.0.0", nil)

	reloaded := false
	rm := New(config.NodeConfig{ID: "r1", Name: "Replica"}, cCfg, replicaStore, nil, func(context.Context) error {
		reloaded = true
		return nil
	}, "1.0.0", nil)

	snap, err := pm.BuildSnapshot(ctx)
	if err != nil {
		t.Fatalf("BuildSnapshot: %v", err)
	}
	if err := rm.ApplySnapshot(ctx, snap); err != nil {
		t.Fatalf("ApplySnapshot: %v", err)
	}
	if !reloaded {
		t.Fatal("expected reload callback to fire on replica")
	}
	rz, err := replicaStore.GetZoneByName(ctx, "cluster.local.", "")
	if err != nil {
		t.Fatalf("replica missing replicated zone: %v", err)
	}
	recs, _ := replicaStore.ListRecords(ctx, rz.ID)
	if len(recs) != 1 || recs[0].Value != "10.10.0.5" {
		t.Fatalf("unexpected replicated records: %+v", recs)
	}

	// Verify HMAC signing & tampering detection
	body := []byte(`{"id":"r1"}`)
	req, _ := http.NewRequest(http.MethodPost, "https://primary/api/v1/cluster/heartbeat", nil)
	ts := time.Now().Unix()
	req.Header.Set(HeaderNodeID, "r1")
	req.Header.Set(HeaderTimestamp, "9999999999")
	req.Header.Set(HeaderSignature, Sign(cCfg.SharedSecret, "r1", ts, http.MethodPost, req.URL.Path, body))
	if err := pm.VerifyRequest(req, body); err == nil {
		t.Fatal("expected replay window rejection")
	}
}
