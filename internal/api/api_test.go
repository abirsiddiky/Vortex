package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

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

func TestAPIAuthZonesFilterAndStats(t *testing.T) {
	st, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	cfg := config.Default()
	cfg.API.JWTSecret = "test-jwt-secret-32-bytes-minimum!"
	cfg.API.DefaultAdminUser = "admin"
	cfg.API.DefaultAdminPassword = "secretpassword123"

	auth := authority.New(cfg.Authority, st, nil)
	flt := filter.New(cfg.Filter, st, nil)
	c := cache.New(cache.Options{MaxMemoryBytes: 8 * 1024 * 1024})
	res, err := resolver.New(cfg.Resolver, nil)
	if err != nil {
		t.Fatal(err)
	}
	guard := security.New(cfg.Security)
	col := stats.New(1000, 7, st, true)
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
		t.Fatal(err)
	}
	h := srv.Handler()

	// 1. Health & OpenAPI are public
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz expected 200, got %d", rec.Code)
	}

	// 2. Protected route rejects unauthenticated caller
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/zones", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", rec.Code)
	}

	// 3. Login & obtain JWT
	loginBody := bytes.NewBufferString(`{"username":"admin","password":"secretpassword123"}`)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", loginBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", rec.Code, rec.Body.String())
	}
	var loginResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &loginResp)
	if loginResp.Token == "" {
		t.Fatal("empty JWT token")
	}

	authReq := func(method, target, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+loginResp.Token)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}

	// 4. Create zone & record
	w := authReq(http.MethodPost, "/api/v1/zones", `{"name":"home.lan","type":"primary","dnssec_enabled":true}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("create zone failed: %d %s", w.Code, w.Body.String())
	}
	var z store.Zone
	_ = json.Unmarshal(w.Body.Bytes(), &z)

	w = authReq(http.MethodPost, "/api/v1/zones/1/records", `{"name":"nas","type":"A","ttl":300,"value":"192.168.1.50"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("create record failed: %d %s", w.Code, w.Body.String())
	}

	// 5. Create custom filter rule & check stats summary
	w = authReq(http.MethodPost, "/api/v1/filter/rules", `{"action":"block","pattern":"ads.test.com","match_type":"wildcard","enabled":true}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("create filter rule failed: %d %s", w.Code, w.Body.String())
	}

	w = authReq(http.MethodGet, "/api/v1/stats/summary", "")
	if w.Code != http.StatusOK {
		t.Fatalf("stats summary failed: %d", w.Code)
	}
}

func TestLoginBruteForceRateLimiter(t *testing.T) {
	st, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	cfg := config.Default()
	cfg.API.JWTSecret = "test-secret-brute-force"
	cfg.API.DefaultAdminUser = "admin"
	cfg.API.DefaultAdminPassword = "correct-password-123"

	srv := New(Dependencies{
		Config:    cfg,
		Store:     st,
		Authority: authority.New(cfg.Authority, st, nil),
		Filter:    filter.New(cfg.Filter, st, nil),
		Cache:     cache.New(cache.Options{MaxMemoryBytes: 4 * 1024 * 1024}),
		Guard:     security.New(cfg.Security),
		Stats:     stats.New(100, 7, nil, false),
		Version:   "test",
	})
	if err := srv.EnsureDefaultAdmin(context.Background()); err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	tryLogin := func(ip, pass string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
			bytes.NewBufferString(`{"username":"admin","password":"`+pass+`"}`))
		req.RemoteAddr = ip + ":54321"
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}

	// 5 failed logins from 198.51.100.5 -> 401 each; 6th attempt -> 429 Too Many Requests + Retry-After!
	for i := 0; i < 5; i++ {
		if w := tryLogin("198.51.100.5", "wrong-pass"); w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt #%d: expected 401, got %d", i+1, w.Code)
		}
	}
	locked := tryLogin("198.51.100.5", "correct-password-123")
	if locked.Code != http.StatusTooManyRequests || locked.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 + Retry-After after 5 failed attempts, got code=%d retry=%q",
			locked.Code, locked.Header().Get("Retry-After"))
	}

	// Different IP is unaffected and logs in cleanly.
	other := tryLogin("198.51.100.6", "correct-password-123")
	if other.Code != http.StatusOK {
		t.Fatalf("expected 200 from unaffected IP, got %d", other.Code)
	}

	// Refresh endpoint returns a fresh JWT for a valid session and rejects unauthenticated callers.
	var loginResp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(other.Body.Bytes(), &loginResp); err != nil || loginResp.Token == "" {
		t.Fatalf("expected login token, err=%v", err)
	}

	unauthRefresh := httptest.NewRecorder()
	h.ServeHTTP(unauthRefresh, httptest.NewRequest(http.MethodPost, "/api/v1/auth/refresh", nil))
	if unauthRefresh.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated refresh, got %d", unauthRefresh.Code)
	}

	refreshReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/refresh", nil)
	refreshReq.Header.Set("Authorization", "Bearer "+loginResp.Token)
	refreshRec := httptest.NewRecorder()
	h.ServeHTTP(refreshRec, refreshReq)
	if refreshRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on refresh, got %d: %s", refreshRec.Code, refreshRec.Body.String())
	}
	var refResp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(refreshRec.Body.Bytes(), &refResp); err != nil || refResp.Token == "" {
		t.Fatalf("expected refreshed token, err=%v", err)
	}
}
