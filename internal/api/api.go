package api

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"sync"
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
	"github.com/vortex-dns/vortex/internal/web"
	"golang.org/x/crypto/acme/autocert"
)

// Dependencies wires all subsystems into the REST API and embedded UI server.
type Dependencies struct {
	Config     *config.Config
	Store      store.Store
	Authority  *authority.Engine
	Filter     *filter.Engine
	Cache      *cache.Cache
	Resolver   *resolver.Resolver
	Guard      *security.Guard
	Stats      *stats.Collector
	Cluster            *cluster.Manager
	DoHHandler         http.Handler
	OnAAAAPolicyChange func(policy string)
	Version            string
	Logger             *slog.Logger
}

// Server serves REST API v1, WebSocket/SSE live feeds, Prometheus /metrics, and the embedded Angular UI.
type Server struct {
	deps         Dependencies
	cfgMu        sync.RWMutex
	http         *http.Server
	certReloader *security.CertReloader
	loginLimiter *loginRateLimiter
	logger       *slog.Logger
}

// New constructs the API HTTP server and registers all routes.
func New(deps Dependencies) *Server {
	logger := deps.Logger
	if logger == nil {
		logger = slog.Default()
	}
	s := &Server{
		deps:         deps,
		loginLimiter: newLoginRateLimiter(5, 5*time.Minute, 5*time.Minute),
		logger:       logger,
	}

	mux := http.NewServeMux()
	s.registerRoutes(mux)

	s.http = &http.Server{
		Addr:              deps.Config.API.Listen,
		Handler:           s.corsMiddleware(mux),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		// WriteTimeout MUST be 0 so long-lived WebSocket/SSE streams are never killed at 60s;
		// individual WebSocket frames and outbound calls enforce their own deadlines.
		WriteTimeout: 0,
		IdleTimeout:  120 * time.Second,
	}
	return s
}

// Handler returns the root HTTP handler (useful for httptest in unit tests).
func (s *Server) Handler() http.Handler {
	return s.http.Handler
}

func (s *Server) registerRoutes(mux *http.ServeMux) {
	// Public operational & docs endpoints
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /readyz", s.handleReadyz)
	mux.HandleFunc("GET /api/v1/openapi.json", s.handleOpenAPI)
	if s.deps.Stats != nil && s.deps.Stats.Metrics() != nil {
		mux.Handle("GET /metrics", s.deps.Stats.Metrics().Handler())
	}
	if s.deps.DoHHandler != nil {
		mux.Handle("/dns-query", s.deps.DoHHandler)
		mux.Handle("/dns-query/{clientID}", s.deps.DoHHandler)
	}

	// Auth
	mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	mux.HandleFunc("GET /api/v1/auth/me", s.requireAuth(s.handleMe))
	mux.HandleFunc("POST /api/v1/auth/refresh", s.requireAuth(s.handleRefresh))

	// Realtime streams (WebSocket + SSE fallback)
	mux.HandleFunc("GET /api/v1/ws", s.handleWebSocket)
	mux.HandleFunc("GET /api/v1/events", s.handleSSE)

	// Stats & Query Log
	mux.HandleFunc("GET /api/v1/stats/summary", s.requireAuth(s.handleStatsSummary))
	mux.HandleFunc("GET /api/v1/stats/history", s.requireAuth(s.handleStatsHistory))
	mux.HandleFunc("GET /api/v1/stats/upstreams", s.requireAuth(s.handleUpstreamStats))
	mux.HandleFunc("GET /api/v1/stats/cache", s.requireAuth(s.handleCacheStats))
	mux.HandleFunc("POST /api/v1/cache/flush", s.requireAdmin(s.handleCacheFlush))
	mux.HandleFunc("GET /api/v1/querylog", s.requireAuth(s.handleQueryLog))

	// Authoritative Zones & Records
	mux.HandleFunc("GET /api/v1/zones", s.requireAuth(s.handleListZones))
	mux.HandleFunc("POST /api/v1/zones", s.requireAdmin(s.handleCreateZone))
	mux.HandleFunc("POST /api/v1/zones/import", s.requireAdmin(s.handleImportZone))
	mux.HandleFunc("GET /api/v1/zones/{id}", s.requireAuth(s.handleGetZone))
	mux.HandleFunc("PUT /api/v1/zones/{id}", s.requireAdmin(s.handleUpdateZone))
	mux.HandleFunc("DELETE /api/v1/zones/{id}", s.requireAdmin(s.handleDeleteZone))
	mux.HandleFunc("GET /api/v1/zones/{id}/records", s.requireAuth(s.handleListRecords))
	mux.HandleFunc("POST /api/v1/zones/{id}/records", s.requireAdmin(s.handleCreateRecord))
	mux.HandleFunc("PUT /api/v1/zones/{id}/records/{recId}", s.requireAdmin(s.handleUpdateRecord))
	mux.HandleFunc("DELETE /api/v1/zones/{id}/records/{recId}", s.requireAdmin(s.handleDeleteRecord))
	mux.HandleFunc("GET /api/v1/zones/{id}/export", s.requireAuth(s.handleExportZone))
	mux.HandleFunc("GET /api/v1/zones/{id}/dnssec", s.requireAuth(s.handleZoneDNSSEC))
	mux.HandleFunc("POST /api/v1/zones/{id}/sync", s.requireAdmin(s.handleSyncSecondaryZone))
	mux.HandleFunc("GET /api/v1/tsig-keys", s.requireAdmin(s.handleListTSIGKeys))
	mux.HandleFunc("POST /api/v1/tsig-keys", s.requireAdmin(s.handleCreateTSIGKey))
	mux.HandleFunc("DELETE /api/v1/tsig-keys/{id}", s.requireAdmin(s.handleDeleteTSIGKey))

	// Filtering & Clients
	mux.HandleFunc("GET /api/v1/filter/status", s.requireAuth(s.handleFilterStatus))
	mux.HandleFunc("GET /api/v1/filter/catalog", s.requireAuth(s.handleBlocklistCatalog))
	mux.HandleFunc("POST /api/v1/filter/catalog/{id}", s.requireAdmin(s.handleSubscribeCatalog))
	mux.HandleFunc("GET /api/v1/filter/services", s.requireAuth(s.handleGetBlockedServices))
	mux.HandleFunc("PUT /api/v1/filter/services", s.requireAdmin(s.handleSetBlockedServices))
	mux.HandleFunc("PUT /api/v1/filter/services/{id}", s.requireAdmin(s.handleToggleBlockedService))
	mux.HandleFunc("PUT /api/v1/filtering/services/{id}", s.requireAdmin(s.handleToggleBlockedService))
	mux.HandleFunc("GET /api/v1/filter/groups", s.requireAuth(s.handleListFilterGroups))
	mux.HandleFunc("POST /api/v1/filter/groups", s.requireAdmin(s.handleCreateFilterGroup))
	mux.HandleFunc("PUT /api/v1/filter/groups/{id}", s.requireAdmin(s.handleUpdateFilterGroup))
	mux.HandleFunc("DELETE /api/v1/filter/groups/{id}", s.requireAdmin(s.handleDeleteFilterGroup))
	mux.HandleFunc("GET /api/v1/filter/lists", s.requireAuth(s.handleListBlocklists))
	mux.HandleFunc("POST /api/v1/filter/lists", s.requireAdmin(s.handleCreateBlocklist))
	mux.HandleFunc("POST /api/v1/filter/lists/refresh", s.requireAdmin(s.handleRefreshAllBlocklists))
	mux.HandleFunc("PUT /api/v1/filter/lists/{id}", s.requireAdmin(s.handleUpdateBlocklist))
	mux.HandleFunc("DELETE /api/v1/filter/lists/{id}", s.requireAdmin(s.handleDeleteBlocklist))
	mux.HandleFunc("POST /api/v1/filter/lists/{id}/refresh", s.requireAdmin(s.handleRefreshBlocklist))
	mux.HandleFunc("GET /api/v1/filter/rules", s.requireAuth(s.handleListFilterRules))
	mux.HandleFunc("POST /api/v1/filter/rules", s.requireAdmin(s.handleCreateFilterRule))
	mux.HandleFunc("PUT /api/v1/filter/rules/{id}", s.requireAdmin(s.handleUpdateFilterRule))
	mux.HandleFunc("DELETE /api/v1/filter/rules/{id}", s.requireAdmin(s.handleDeleteFilterRule))
	mux.HandleFunc("GET /api/v1/filter/rewrites", s.requireAuth(s.handleListDNSRewrites))
	mux.HandleFunc("POST /api/v1/filter/rewrites", s.requireAdmin(s.handleCreateDNSRewrite))
	mux.HandleFunc("PUT /api/v1/filter/rewrites/{id}", s.requireAdmin(s.handleUpdateDNSRewrite))
	mux.HandleFunc("DELETE /api/v1/filter/rewrites/{id}", s.requireAdmin(s.handleDeleteDNSRewrite))
	mux.HandleFunc("GET /api/v1/clients", s.requireAuth(s.handleListClients))
	mux.HandleFunc("POST /api/v1/clients", s.requireAdmin(s.handleCreateClient))
	mux.HandleFunc("PUT /api/v1/clients/{id}", s.requireAdmin(s.handleUpdateClient))
	mux.HandleFunc("DELETE /api/v1/clients/{id}", s.requireAdmin(s.handleDeleteClient))

	// Upstreams management (CRUD, live test, bootstrap, fallback, bulk edit)
	mux.HandleFunc("GET /api/v1/upstreams", s.requireAuth(s.handleListUpstreams))
	mux.HandleFunc("POST /api/v1/upstreams", s.requireAdmin(s.handleCreateUpstream))
	mux.HandleFunc("POST /api/v1/upstreams/test", s.requireAdmin(s.handleTestUpstream))
	mux.HandleFunc("PUT /api/v1/upstreams/bootstrap", s.requireAdmin(s.handleSetBootstrapUpstreams))
	mux.HandleFunc("PUT /api/v1/upstreams/fallback", s.requireAdmin(s.handleSetFallbackUpstreams))
	mux.HandleFunc("PUT /api/v1/upstreams/bulk", s.requireAdmin(s.handleBulkUpstreams))
	mux.HandleFunc("PATCH /api/v1/upstreams/{id}", s.requireAdmin(s.handlePatchUpstream))
	mux.HandleFunc("DELETE /api/v1/upstreams/{id}", s.requireAdmin(s.handleDeleteUpstream))

	// Config, Tokens, Users
	mux.HandleFunc("GET /api/v1/config", s.requireAuth(s.handleGetConfig))
	mux.HandleFunc("PUT /api/v1/config", s.requireAdmin(s.handleUpdateConfig))
	mux.HandleFunc("GET /api/v1/tokens", s.requireAdmin(s.handleListTokens))
	mux.HandleFunc("POST /api/v1/tokens", s.requireAdmin(s.handleCreateToken))
	mux.HandleFunc("DELETE /api/v1/tokens/{id}", s.requireAdmin(s.handleDeleteToken))
	mux.HandleFunc("GET /api/v1/users", s.requireAdmin(s.handleListUsers))
	mux.HandleFunc("POST /api/v1/users", s.requireAdmin(s.handleCreateUser))
	mux.HandleFunc("DELETE /api/v1/users/{id}", s.requireAdmin(s.handleDeleteUser))

	// Cluster management + HMAC-authenticated replication endpoints
	mux.HandleFunc("GET /api/v1/cluster/nodes", s.requireAuth(s.handleClusterNodes))
	mux.HandleFunc("POST /api/v1/cluster/sync", s.requireAdmin(s.handleClusterSync))
	mux.HandleFunc("GET /api/v1/cluster/snapshot", s.handleClusterSnapshot)
	mux.HandleFunc("POST /api/v1/cluster/heartbeat", s.handleClusterHeartbeat)

	// Embedded Angular SPA
	mux.Handle("/", web.Handler())
}

// Start launches the HTTP/HTTPS API & UI server (supporting static TLS or ACME autocert).
func (s *Server) Start(ctx context.Context) error {
	if err := s.EnsureDefaultAdmin(ctx); err != nil {
		return err
	}
	s.updateGauges()

	tlsCfg := s.deps.Config.API.TLS
	go func() {
		var err error
		if tlsCfg.Enabled && tlsCfg.Autocert && len(tlsCfg.AutocertDomains) > 0 {
			m := &autocert.Manager{
				Prompt:     autocert.AcceptTOS,
				HostPolicy: autocert.HostWhitelist(tlsCfg.AutocertDomains...),
				Cache:      autocert.DirCache(tlsCfg.AutocertCacheDir),
			}
			s.http.TLSConfig = &tls.Config{
				GetCertificate: m.GetCertificate,
				MinVersion:     tls.VersionTLS12,
			}
			s.logger.Info("REST API & Web UI listening (ACME autocert TLS)", "addr", s.http.Addr)
			err = s.http.ListenAndServeTLS("", "")
		} else if tlsCfg.Enabled && tlsCfg.CertFile != "" && tlsCfg.KeyFile != "" {
			reloader, rerr := security.NewCertReloader(tlsCfg.CertFile, tlsCfg.KeyFile, s.logger.With("listener", "api"))
			if rerr != nil {
				s.logger.Error("API TLS cert load error", "err", rerr)
				return
			}
			if werr := reloader.Watch(ctx); werr != nil {
				s.logger.Warn("API TLS cert fsnotify watch unavailable", "err", werr)
			}
			s.certReloader = reloader
			s.http.TLSConfig = &tls.Config{
				GetCertificate: reloader.GetCertificate,
				MinVersion:     tls.VersionTLS12,
			}
			s.logger.Info("REST API & Web UI listening (TLS with hot-reload)", "addr", s.http.Addr)
			err = s.http.ListenAndServeTLS("", "")
		} else {
			s.logger.Info("REST API & Web UI listening", "addr", s.http.Addr)
			err = s.http.ListenAndServe()
		}
		if err != nil && err != http.ErrServerClosed {
			s.logger.Error("API server error", "err", err)
		}
	}()
	return nil
}

// Shutdown gracefully drains HTTP and WebSocket connections.
func (s *Server) Shutdown(ctx context.Context) error {
	if s.certReloader != nil {
		_ = s.certReloader.Close()
	}
	return s.http.Shutdown(ctx)
}

func (s *Server) updateGauges() {
	if s.deps.Stats == nil || s.deps.Stats.Metrics() == nil {
		return
	}
	m := s.deps.Stats.Metrics()
	if s.deps.Cache != nil {
		cs := s.deps.Cache.Stats()
		m.CacheEntries.Set(float64(cs.Entries))
		m.CacheHitRatio.Set(cs.HitRatio)
		m.PacketCacheEntries.Set(float64(cs.PacketCache.Entries))
		m.PacketCacheDeferred.Set(float64(cs.PacketCache.DeferredLookups + cs.PacketCache.DeferredInserts))
	}
	if s.deps.Filter != nil {
		m.FilterRules.Set(float64(s.deps.Filter.RuleCount()))
	}
	if s.deps.Authority != nil {
		m.ZonesLoaded.Set(float64(s.deps.Authority.ZoneCount()))
	}
}

func (s *Server) corsMiddleware(next http.Handler) http.Handler {
	allowed := make(map[string]bool)
	allowAll := false
	for _, o := range s.deps.Config.API.CORSOrigins {
		if o == "*" {
			allowAll = true
		}
		allowed[strings.TrimRight(o, "/")] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := strings.TrimRight(r.Header.Get("Origin"), "/")
		if origin != "" && (allowAll || allowed[origin]) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
