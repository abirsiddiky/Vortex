package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/vortex-dns/vortex/internal/filter"
	"github.com/vortex-dns/vortex/internal/store"
)

func (s *Server) handleListBlocklists(w http.ResponseWriter, r *http.Request) {
	lists, err := s.deps.Store.ListBlocklists(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if lists == nil {
		lists = []store.Blocklist{}
	}
	writeJSON(w, http.StatusOK, lists)
}

func (s *Server) handleCreateBlocklist(w http.ResponseWriter, r *http.Request) {
	var bl store.Blocklist
	if err := json.NewDecoder(r.Body).Decode(&bl); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if bl.Name == "" || bl.URL == "" {
		writeError(w, http.StatusBadRequest, "name and url are required")
		return
	}
	if err := s.deps.Store.CreateBlocklist(r.Context(), &bl); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "blocklist URL already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if bl.Enabled {
		go func(id int64) {
			_ = s.deps.Filter.RefreshBlocklist(context.Background(), id)
			s.updateGauges()
		}(bl.ID)
	}
	writeJSON(w, http.StatusCreated, bl)
}

func (s *Server) handleUpdateBlocklist(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid blocklist id")
		return
	}
	existing, err := s.deps.Store.GetBlocklist(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "blocklist not found")
		return
	}
	var payload store.Blocklist
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	existing.Name = payload.Name
	existing.URL = payload.URL
	if payload.Format != "" {
		existing.Format = payload.Format
	}
	if payload.ListType != "" {
		existing.ListType = payload.ListType
	}
	if len(payload.GroupIDs) > 0 {
		existing.GroupIDs = payload.GroupIDs
	}
	existing.Enabled = payload.Enabled
	if !existing.Enabled {
		// Immediately cancel any hanging download for this list so Disable responds in <200ms.
		s.deps.Filter.CancelBlocklistOp(id)
		existing.State = "disabled"
		existing.NextRetryAt = nil
	} else {
		if existing.RuleCount > 0 {
			existing.State = "ok"
		} else {
			existing.State = "downloading"
		}
	}
	if err := s.deps.Store.UpdateBlocklist(r.Context(), existing); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if existing.Enabled && existing.RuleCount == 0 && existing.URL != "" {
		go func(listID int64) {
			_ = s.deps.Filter.RefreshBlocklist(context.Background(), listID)
			s.updateGauges()
		}(id)
	} else {
		s.deps.Filter.TriggerReload(s.updateGauges)
	}
	writeJSON(w, http.StatusOK, existing)
}

func (s *Server) handleDeleteBlocklist(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid blocklist id")
		return
	}
	// Cancel any in-flight download for this list before deleting so Delete responds in <200ms.
	s.deps.Filter.CancelBlocklistOp(id)
	if err := s.deps.Store.DeleteBlocklist(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "blocklist not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.deps.Filter.RemoveListCache(id)
	s.deps.Filter.TriggerReload(s.updateGauges)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleRefreshBlocklist(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid blocklist id")
		return
	}
	if err := s.deps.Filter.RefreshBlocklist(r.Context(), id); err != nil {
		if errors.Is(err, context.Canceled) {
			writeError(w, http.StatusConflict, "refresh cancelled because the list was disabled or deleted")
			return
		}
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	s.updateGauges()
	bl, _ := s.deps.Store.GetBlocklist(r.Context(), id)
	writeJSON(w, http.StatusOK, bl)
}

func (s *Server) handleRefreshAllBlocklists(w http.ResponseWriter, r *http.Request) {
	summary := s.deps.Filter.RefreshAllBlocklists(r.Context())
	s.updateGauges()
	writeJSON(w, http.StatusOK, summary)
}

func (s *Server) handleListFilterRules(w http.ResponseWriter, r *http.Request) {
	rules, err := s.deps.Store.ListFilterRules(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rules == nil {
		rules = []store.FilterRule{}
	}
	writeJSON(w, http.StatusOK, rules)
}

func (s *Server) handleCreateFilterRule(w http.ResponseWriter, r *http.Request) {
	var rule store.FilterRule
	if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if rule.Pattern == "" || (rule.Action != "block" && rule.Action != "allow") {
		writeError(w, http.StatusBadRequest, "valid action (block|allow) and pattern are required")
		return
	}
	if err := s.deps.Store.CreateFilterRule(r.Context(), &rule); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.deps.Filter.ReloadCustomOverlay(r.Context())
	if s.deps.Cache != nil {
		if rule.MatchType == "" || rule.MatchType == "exact" {
			s.deps.Cache.FlushDomain(rule.Pattern)
		} else {
			s.deps.Cache.Flush()
		}
	}
	s.updateGauges()
	writeJSON(w, http.StatusCreated, rule)
}

func (s *Server) handleUpdateFilterRule(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid rule id")
		return
	}
	var rule store.FilterRule
	if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	rule.ID = id
	if err := s.deps.Store.UpdateFilterRule(r.Context(), &rule); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "rule not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.deps.Filter.ReloadCustomOverlay(r.Context())
	if s.deps.Cache != nil {
		s.deps.Cache.Flush()
	}
	s.updateGauges()
	writeJSON(w, http.StatusOK, rule)
}

func (s *Server) handleDeleteFilterRule(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid rule id")
		return
	}
	if err := s.deps.Store.DeleteFilterRule(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "rule not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.deps.Filter.ReloadCustomOverlay(r.Context())
	if s.deps.Cache != nil {
		s.deps.Cache.Flush()
	}
	s.updateGauges()
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleFilterStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"rule_count":   s.deps.Filter.RuleCount(),
		"memory_bytes": s.deps.Filter.MemoryBytes(),
	})
}

func (s *Server) handleListClients(w http.ResponseWriter, r *http.Request) {
	clients, err := s.deps.Store.ListClientPolicies(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if clients == nil {
		clients = []store.ClientPolicy{}
	}
	writeJSON(w, http.StatusOK, clients)
}

func (s *Server) handleCreateClient(w http.ResponseWriter, r *http.Request) {
	var p store.ClientPolicy
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if p.Name == "" || p.Identifier == "" {
		writeError(w, http.StatusBadRequest, "name and identifier (IP, CIDR, or ClientID label) are required")
		return
	}
	if err := s.deps.Store.CreateClientPolicy(r.Context(), &p); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "client identifier already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.deps.Filter.Reload(r.Context())
	if s.deps.Resolver != nil {
		s.deps.Resolver.InvalidateClientUpstreams()
	}
	writeJSON(w, http.StatusCreated, p)
}

func (s *Server) handleUpdateClient(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid client id")
		return
	}
	var p store.ClientPolicy
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	p.ID = id
	if err := s.deps.Store.UpdateClientPolicy(r.Context(), &p); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.deps.Filter.Reload(r.Context())
	if s.deps.Resolver != nil {
		s.deps.Resolver.InvalidateClientUpstreams()
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleDeleteClient(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid client id")
		return
	}
	if err := s.deps.Store.DeleteClientPolicy(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.deps.Filter.Reload(r.Context())
	if s.deps.Resolver != nil {
		s.deps.Resolver.InvalidateClientUpstreams()
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListFilterGroups(w http.ResponseWriter, r *http.Request) {
	groups, err := s.deps.Store.ListFilterGroups(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if groups == nil {
		groups = []store.FilterGroup{}
	}
	writeJSON(w, http.StatusOK, groups)
}

func (s *Server) handleCreateFilterGroup(w http.ResponseWriter, r *http.Request) {
	var g store.FilterGroup
	if err := json.NewDecoder(r.Body).Decode(&g); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if g.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	if err := s.deps.Store.CreateFilterGroup(r.Context(), &g); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "filter group name already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.deps.Filter.Reload(r.Context())
	writeJSON(w, http.StatusCreated, g)
}

func (s *Server) handleUpdateFilterGroup(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid group id")
		return
	}
	var g store.FilterGroup
	if err := json.NewDecoder(r.Body).Decode(&g); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	g.ID = id
	if g.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	if err := s.deps.Store.UpdateFilterGroup(r.Context(), &g); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "filter group not found")
			return
		}
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "filter group name already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.deps.Filter.Reload(r.Context())
	s.updateGauges()
	writeJSON(w, http.StatusOK, g)
}

func (s *Server) handleDeleteFilterGroup(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid group id")
		return
	}
	if err := s.deps.Store.DeleteFilterGroup(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrProtected) {
			writeError(w, http.StatusBadRequest, "default filter group 0 cannot be deleted")
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "filter group not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.deps.Filter.Reload(r.Context())
	s.updateGauges()
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListDNSRewrites(w http.ResponseWriter, r *http.Request) {
	rewrites, err := s.deps.Store.ListDNSRewrites(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rewrites == nil {
		rewrites = []store.DNSRewrite{}
	}
	writeJSON(w, http.StatusOK, rewrites)
}

func (s *Server) handleCreateDNSRewrite(w http.ResponseWriter, r *http.Request) {
	var rw store.DNSRewrite
	if err := json.NewDecoder(r.Body).Decode(&rw); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if rw.Domain == "" || rw.Answer == "" {
		writeError(w, http.StatusBadRequest, "domain and answer are required")
		return
	}
	if err := s.deps.Store.CreateDNSRewrite(r.Context(), &rw); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.deps.Filter.ReloadCustomOverlay(r.Context())
	if s.deps.Cache != nil {
		s.deps.Cache.FlushDomain(rw.Domain)
	}
	writeJSON(w, http.StatusCreated, rw)
}

func (s *Server) handleUpdateDNSRewrite(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid rewrite id")
		return
	}
	var rw store.DNSRewrite
	if err := json.NewDecoder(r.Body).Decode(&rw); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	rw.ID = id
	if rw.Domain == "" || rw.Answer == "" {
		writeError(w, http.StatusBadRequest, "domain and answer are required")
		return
	}
	if err := s.deps.Store.UpdateDNSRewrite(r.Context(), &rw); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "rewrite not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.deps.Filter.ReloadCustomOverlay(r.Context())
	if s.deps.Cache != nil {
		s.deps.Cache.FlushDomain(rw.Domain)
	}
	writeJSON(w, http.StatusOK, rw)
}

func (s *Server) handleDeleteDNSRewrite(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid rewrite id")
		return
	}
	if err := s.deps.Store.DeleteDNSRewrite(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "rewrite not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.deps.Filter.ReloadCustomOverlay(r.Context())
	if s.deps.Cache != nil {
		s.deps.Cache.Flush()
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleBlocklistCatalog(w http.ResponseWriter, r *http.Request) {
	existing, err := s.deps.Store.ListBlocklists(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	installedByURL := make(map[string]int64, len(existing))
	for _, l := range existing {
		installedByURL[strings.TrimSpace(strings.ToLower(l.URL))] = l.ID
	}

	type catalogResponseItem struct {
		filter.CatalogEntry
		Installed   bool  `json:"installed"`
		BlocklistID int64 `json:"blocklist_id,omitempty"`
	}
	cat := filter.BlocklistCatalog()
	out := make([]catalogResponseItem, 0, len(cat))
	for _, entry := range cat {
		id, ok := installedByURL[strings.TrimSpace(strings.ToLower(entry.URL))]
		out = append(out, catalogResponseItem{
			CatalogEntry: entry,
			Installed:    ok,
			BlocklistID:  id,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleSubscribeCatalog(w http.ResponseWriter, r *http.Request) {
	catalogID := r.PathValue("id")
	entry, ok := filter.FindCatalogEntry(catalogID)
	if !ok {
		writeError(w, http.StatusNotFound, "catalog list not found")
		return
	}
	bl := store.Blocklist{
		Name:     entry.Name,
		URL:      entry.URL,
		Format:   entry.Format,
		ListType: entry.ListType,
		Enabled:  true,
	}
	if err := s.deps.Store.CreateBlocklist(r.Context(), &bl); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "blocklist already subscribed")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	go func(id int64) {
		_ = s.deps.Filter.RefreshBlocklist(context.Background(), id)
		s.updateGauges()
	}(bl.ID)
	writeJSON(w, http.StatusCreated, bl)
}

func (s *Server) handleGetBlockedServices(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"catalog": filter.ServiceCatalog(),
		"blocked": s.deps.Filter.BlockedServices(),
	})
}

func (s *Server) handleSetBlockedServices(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Blocked []string `json:"blocked"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := s.deps.Filter.SetBlockedServices(r.Context(), body.Blocked); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if s.deps.Cache != nil {
		s.deps.Cache.Flush()
	}
	s.updateGauges()
	writeJSON(w, http.StatusOK, map[string]any{
		"catalog": filter.ServiceCatalog(),
		"blocked": s.deps.Filter.BlockedServices(),
	})
}

func (s *Server) handleToggleBlockedService(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		Blocked bool `json:"blocked"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	blockedList, err := s.deps.Filter.ToggleBlockedService(r.Context(), id, body.Blocked)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.deps.Cache != nil {
		s.deps.Cache.Flush()
	}
	s.updateGauges()
	writeJSON(w, http.StatusOK, map[string]any{
		"service_id": id,
		"is_blocked": body.Blocked,
		"catalog":    filter.ServiceCatalog(),
		"blocked":    blockedList,
	})
}
