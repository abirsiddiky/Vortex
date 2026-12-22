package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/vortex-dns/vortex/internal/authority"
	"github.com/vortex-dns/vortex/internal/cache"
	"github.com/vortex-dns/vortex/internal/cluster"
	"github.com/vortex-dns/vortex/internal/config"
	"github.com/vortex-dns/vortex/internal/filter"
	"github.com/vortex-dns/vortex/internal/resolver"
	"github.com/vortex-dns/vortex/internal/security"
	"github.com/vortex-dns/vortex/internal/stats"
	"github.com/vortex-dns/vortex/internal/store"
)

func newTestAPIServer(t *testing.T) (*Server, string) {
	t.Helper()
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "test.db"), 4)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	cfg := config.Default()
	cfg.API.JWTSecret = "test-jwt-secret-32-bytes-minimum!"
	cfg.API.DefaultAdminUser = "admin"
	cfg.API.DefaultAdminPassword = "secretpassword123"

	auth := authority.New(cfg.Authority, st, nil)
	flt := filter.New(cfg.Filter, st, nil)
	c := cache.New(cache.Options{MaxMemoryBytes: 8 * 1024 * 1024})
	res, err := resolver.New(cfg.Resolver, nil)
	if err != nil {
		t.Fatalf("new resolver: %v", err)
	}
	guard := security.New(cfg.Security)
	col := stats.New(1000, 7, st, false)
	t.Cleanup(func() { col.Close() })
	cm := cluster.New(cfg.Node, cfg.Cluster, st, nil, nil, "1.0.0", nil)

	srv := New(Dependencies{
		Config:    cfg,
		Store:     st,
		Authority: auth,
		Filter:    flt,
		Cache:     c,
		Resolver:  res,
		Guard:     guard,
		Stats:     col,
		Cluster:   cm,
		Version:   "1.0.0-test",
	})
	if err := srv.EnsureDefaultAdmin(context.Background()); err != nil {
		t.Fatalf("ensure admin: %v", err)
	}
	loginBody := []byte(`{"username":"admin","password":"secretpassword123"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(loginBody))
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return srv, out.Token
}

func TestAPIBlocklistDisableAndDeleteFastDuringHangingDownload(t *testing.T) {
	started := make(chan struct{}, 2)
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-r.Context().Done():
		case <-time.After(30 * time.Second):
		}
	}))
	defer slowSrv.Close()

	srv, token := newTestAPIServer(t)

	// Create two lists pointing at the hanging server.
	bl1 := &store.Blocklist{Name: "Hang 1", URL: slowSrv.URL + "/1", Format: "adblock", Enabled: true}
	bl2 := &store.Blocklist{Name: "Hang 2", URL: slowSrv.URL + "/2", Format: "adblock", Enabled: true}
	if err := srv.deps.Store.CreateBlocklist(context.Background(), bl1); err != nil {
		t.Fatalf("create bl1: %v", err)
	}
	if err := srv.deps.Store.CreateBlocklist(context.Background(), bl2); err != nil {
		t.Fatalf("create bl2: %v", err)
	}

	// Start hanging downloads for both.
	go func() { _ = srv.deps.Filter.RefreshBlocklist(context.Background(), bl1.ID) }()
	go func() { _ = srv.deps.Filter.RefreshBlocklist(context.Background(), bl2.ID) }()
	for i := 0; i < 2; i++ {
		select {
		case <-started:
		case <-time.After(3 * time.Second):
			t.Fatalf("hanging download %d did not start", i+1)
		}
	}

	// Disable bl1 via HTTP PUT -> must return 200 in < 200ms!
	body, _ := json.Marshal(map[string]any{"name": bl1.Name, "url": bl1.URL, "enabled": false})
	req := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/api/v1/filter/lists/%d", bl1.ID), bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	t0 := time.Now()
	srv.Handler().ServeHTTP(rec, req)
	elapsed := time.Since(t0)
	if rec.Code != http.StatusOK {
		t.Fatalf("disable status=%d body=%s", rec.Code, rec.Body.String())
	}
	if elapsed > 200*time.Millisecond {
		t.Fatalf("disable took %v (want <200ms)", elapsed)
	}

	// Delete bl2 via HTTP DELETE -> must return 204 in < 200ms!
	delReq := httptest.NewRequest(http.MethodDelete, fmt.Sprintf("/api/v1/filter/lists/%d", bl2.ID), nil)
	delReq.Header.Set("Authorization", "Bearer "+token)
	delRec := httptest.NewRecorder()
	t1 := time.Now()
	srv.Handler().ServeHTTP(delRec, delReq)
	elapsedDel := time.Since(t1)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("delete status=%d body=%s", delRec.Code, delRec.Body.String())
	}
	if elapsedDel > 200*time.Millisecond {
		t.Fatalf("delete took %v (want <200ms)", elapsedDel)
	}
}
