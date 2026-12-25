package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/vortex-dns/vortex/internal/config"
	"github.com/vortex-dns/vortex/internal/netutil"
	"github.com/vortex-dns/vortex/internal/store"
)

func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	s.cfgMu.RLock()
	redacted := s.deps.Config.Redacted()
	s.cfgMu.RUnlock()
	writeJSON(w, http.StatusOK, redacted)
}

func (s *Server) handleUpdateConfig(w http.ResponseWriter, r *http.Request) {
	var patch struct {
		DNS       *config.DNSConfig       `json:"dns"`
		Network   *config.NetworkConfig   `json:"network"`
		Resolver  *config.ResolverConfig  `json:"resolver"`
		Authority *config.AuthorityConfig `json:"authority"`
		Filter    *config.FilterConfig    `json:"filter"`
		Security  *config.SecurityConfig  `json:"security"`
	}
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()

	if patch.DNS != nil && patch.DNS.AAAAPolicy != "" {
		pol := strings.ToLower(strings.TrimSpace(patch.DNS.AAAAPolicy))
		switch pol {
		case "pass", "filter-when-ipv6-down", "always-filter":
			s.deps.Config.DNS.AAAAPolicy = pol
			if s.deps.OnAAAAPolicyChange != nil {
				s.deps.OnAAAAPolicyChange(pol)
			}
			if s.deps.Cache != nil {
				s.deps.Cache.Flush()
			}
		default:
			writeError(w, http.StatusBadRequest, "invalid dns.aaaa_policy (want pass, filter-when-ipv6-down, or always-filter)")
			return
		}
	}

	if patch.Network != nil {
		mode, err := netutil.ParseIPv6Mode(patch.Network.IPv6)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.deps.Config.Network.IPv6 = mode.String()
		if s.deps.Resolver != nil && s.deps.Resolver.OutboundDialer() != nil {
			s.deps.Resolver.OutboundDialer().SetIPv6Mode(mode)
		}
	}

	if patch.Resolver != nil {
		if err := s.deps.Resolver.UpdateConfig(*patch.Resolver); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.deps.Config.Resolver = *patch.Resolver
	}
	if patch.Authority != nil {
		if err := s.deps.Authority.UpdateConfig(r.Context(), *patch.Authority); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.deps.Config.Authority = *patch.Authority
		if s.deps.Cache != nil {
			s.deps.Cache.Flush()
		}
	}
	if patch.Filter != nil {
		if err := s.deps.Filter.UpdateConfig(r.Context(), *patch.Filter); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.deps.Config.Filter = *patch.Filter
	}
	if patch.Security != nil {
		s.deps.Guard.UpdateConfig(*patch.Security)
		s.deps.Config.Security = *patch.Security
	}
	writeJSON(w, http.StatusOK, s.deps.Config.Redacted())
}

func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request) {
	tokens, err := s.deps.Store.ListAPITokens(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if tokens == nil {
		tokens = []store.APIToken{}
	}
	writeJSON(w, http.StatusOK, tokens)
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name          string `json:"name"`
		Role          string `json:"role"`
		ExpiresInDays int    `json:"expires_in_days"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	raw, prefix, hash, err := GenerateAPIToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	tok := &store.APIToken{
		Name:      body.Name,
		TokenHash: hash,
		Prefix:    prefix,
		Role:      body.Role,
	}
	if body.ExpiresInDays > 0 {
		exp := time.Now().UTC().AddDate(0, 0, body.ExpiresInDays)
		tok.ExpiresAt = &exp
	}
	if err := s.deps.Store.CreateAPIToken(r.Context(), tok); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"token":  raw,
		"record": tok,
	})
}

func (s *Server) handleDeleteToken(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid token id")
		return
	}
	if err := s.deps.Store.DeleteAPIToken(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "token not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.deps.Store.ListUsers(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, users)
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Username == "" || len(body.Password) < 8 {
		writeError(w, http.StatusBadRequest, "username and password (min 8 chars) are required")
		return
	}
	hash, err := HashPassword(body.Password)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	u := &store.User{Username: body.Username, PasswordHash: hash, Role: body.Role}
	if err := s.deps.Store.CreateUser(r.Context(), u); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "username already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, u)
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid user id")
		return
	}
	if err := s.deps.Store.DeleteUser(r.Context(), id); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- Cluster endpoints ---

func (s *Server) handleClusterNodes(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.deps.Cluster.ListNodes(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled": s.deps.Config.Cluster.Enabled,
		"role":    s.deps.Config.Cluster.Role,
		"node_id": s.deps.Config.Node.ID,
		"nodes":   nodes,
	})
}

func (s *Server) handleClusterSync(w http.ResponseWriter, r *http.Request) {
	if err := s.deps.Cluster.SyncNow(r.Context()); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "synced"})
}

func (s *Server) handleClusterSnapshot(w http.ResponseWriter, r *http.Request) {
	if err := s.deps.Cluster.VerifyRequest(r, nil); err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	snap, err := s.deps.Cluster.BuildSnapshot(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleClusterHeartbeat(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1024*1024))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.deps.Cluster.VerifyRequest(r, body); err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	var node store.ClusterNode
	if err := json.Unmarshal(body, &node); err != nil {
		writeError(w, http.StatusBadRequest, "invalid node payload")
		return
	}
	if err := s.deps.Cluster.RegisterHeartbeat(r.Context(), node); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// --- Health & Readiness ---

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"version": s.deps.Version,
		"node_id": s.deps.Config.Node.ID,
	})
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if err := s.deps.Store.Ping(r.Context()); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "not_ready", "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ready"})
}
