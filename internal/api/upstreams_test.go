package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/config"
)

func startLocalTestDNS(t *testing.T, answerIP string) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp4: %v", err)
	}
	srv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			resp := new(dns.Msg)
			resp.SetReply(r)
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP(answerIP),
			})
			_ = w.WriteMsg(resp)
		}),
	}
	ready := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(ready) }
	go func() { _ = srv.ActivateAndServe() }()
	<-ready
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func TestAPIUpstreamsCRUDTestBootstrapFallbackAndPersistence(t *testing.T) {
	srv, token := newTestAPIServer(t)
	h := srv.Handler()
	mockDNS := startLocalTestDNS(t, "198.51.100.42")

	doJSON := func(method, path string, payload any) *httptest.ResponseRecorder {
		var body *bytes.Reader
		if payload != nil {
			b, _ := json.Marshal(payload)
			body = bytes.NewReader(b)
		} else {
			body = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, body)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Test upstream endpoint against local mock DNS.
	rec := doJSON(http.MethodPost, "/api/v1/upstreams/test", map[string]string{"address": "udp://" + mockDNS})
	if rec.Code != http.StatusOK {
		t.Fatalf("test upstream status=%d body=%s", rec.Code, rec.Body.String())
	}
	var testOut struct {
		OK         bool   `json:"ok"`
		Protocol   string `json:"protocol"`
		ResolvedIP string `json:"resolved_ip"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &testOut)
	if !testOut.OK || testOut.Protocol != "udp" || testOut.ResolvedIP != "198.51.100.42" {
		t.Fatalf("unexpected test result: %+v", testOut)
	}

	// 2. Add custom domain-scoped upstream + DoT upstream.
	rec = doJSON(http.MethodPost, "/api/v1/upstreams", map[string]any{
		"name":    "Internal LAN",
		"address": "[/internal.lan/]" + mockDNS,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create domain upstream failed: %d %s", rec.Code, rec.Body.String())
	}
	var created struct {
		Upstream config.UpstreamConfig `json:"upstream"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	if created.Upstream.ID == "" || len(created.Upstream.Domains) != 1 || created.Upstream.Domains[0] != "internal.lan" {
		t.Fatalf("unexpected created upstream: %+v", created.Upstream)
	}

	// 3. Disable and rename via PATCH.
	rec = doJSON(http.MethodPatch, "/api/v1/upstreams/"+created.Upstream.ID, map[string]any{
		"name":    "Renamed LAN",
		"enabled": false,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("patch failed: %d %s", rec.Code, rec.Body.String())
	}

	// 4. Bulk replace with a single default upstream, then verify disabling/deleting the last enabled one is REFUSED!
	rec = doJSON(http.MethodPut, "/api/v1/upstreams/bulk", map[string]any{
		"lines": []string{"udp://" + mockDNS, "[/internal.lan/]" + mockDNS},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("bulk put failed: %d %s", rec.Code, rec.Body.String())
	}
	var state struct {
		Upstreams []UpstreamView `json:"upstreams"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &state)
	if len(state.Upstreams) != 2 {
		t.Fatalf("expected 2 upstreams after bulk replace, got %d", len(state.Upstreams))
	}
	soleDefaultID := state.Upstreams[0].ID

	// Disabling the sole enabled default upstream (with no fallback) MUST fail with 400!
	rec = doJSON(http.MethodPatch, "/api/v1/upstreams/"+soleDefaultID, map[string]any{"enabled": false})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 refusing to disable last enabled upstream, got %d %s", rec.Code, rec.Body.String())
	}
	// Deleting the sole enabled default upstream (with no fallback) MUST also fail with 400!
	rec = doJSON(http.MethodDelete, "/api/v1/upstreams/"+soleDefaultID, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 refusing to delete last enabled upstream, got %d %s", rec.Code, rec.Body.String())
	}

	// 5. Add a fallback upstream and update bootstrap DNS; now disabling soleDefaultID is allowed!
	rec = doJSON(http.MethodPut, "/api/v1/upstreams/fallback", map[string]any{
		"lines": []string{"1.1.1.1"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("set fallback failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(http.MethodPut, "/api/v1/upstreams/bootstrap", map[string]any{
		"servers": []string{"1.1.1.1", "9.9.9.9"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("set bootstrap failed: %d %s", rec.Code, rec.Body.String())
	}

	// 6. Verify persistence across simulated server restart!
	freshCfg := config.Default()
	LoadPersistedUpstreams(context.Background(), srv.deps.Store, freshCfg)
	if len(freshCfg.Resolver.Upstreams) != 2 || len(freshCfg.Resolver.FallbackUpstreams) != 1 || len(freshCfg.Resolver.BootstrapDNS) != 2 {
		t.Fatalf("persisted upstreams did not survive restart: up=%d fb=%d boot=%d",
			len(freshCfg.Resolver.Upstreams), len(freshCfg.Resolver.FallbackUpstreams), len(freshCfg.Resolver.BootstrapDNS))
	}
}
