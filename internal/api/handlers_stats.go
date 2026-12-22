package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/vortex-dns/vortex/internal/stats"
)

func (s *Server) handleStatsSummary(w http.ResponseWriter, r *http.Request) {
	s.updateGauges()
	writeJSON(w, http.StatusOK, map[string]any{
		"summary":      s.deps.Stats.Summary(),
		"cache":        s.deps.Cache.Stats(),
		"upstreams":    s.deps.Resolver.UpstreamStats(),
		"recursive":    s.deps.Resolver.RecursiveStats(),
		"filter_rules": s.deps.Filter.RuleCount(),
		"zones":        s.deps.Authority.ZoneCount(),
	})
}

func (s *Server) handleStatsHistory(w http.ResponseWriter, r *http.Request) {
	window := r.URL.Query().Get("window")
	if window == "" {
		window = "24h"
	}
	granularity := r.URL.Query().Get("granularity")
	buckets, err := s.deps.Stats.HistoryWithGranularity(r.Context(), window, granularity)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, buckets)
}

func (s *Server) handleUpstreamStats(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.deps.Resolver.UpstreamStats())
}

func (s *Server) handleCacheStats(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.deps.Cache.Stats())
}

func (s *Server) handleCacheFlush(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Domain string `json:"domain"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	var removed int64
	if body.Domain != "" {
		removed = s.deps.Cache.FlushDomain(body.Domain)
	} else {
		removed = s.deps.Cache.Flush()
		if s.deps.Resolver != nil {
			s.deps.Resolver.FlushRecursiveCaches()
		}
	}
	s.updateGauges()
	writeJSON(w, http.StatusOK, map[string]any{"flushed_entries": removed})
}

func (s *Server) handleQueryLog(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	beforeID, _ := strconv.ParseUint(q.Get("before_id"), 10, 64)
	since := parseOptionalTimeParam(q.Get("since"))
	until := parseOptionalTimeParam(q.Get("until"))

	entries := s.deps.Stats.QueryLogContext(r.Context(), stats.QueryLogFilter{
		Search:   q.Get("search"),
		Status:   q.Get("status"),
		Client:   q.Get("client"),
		Type:     q.Get("type"),
		BeforeID: beforeID,
		Since:    since,
		Until:    until,
		Limit:    limit,
		Offset:   offset,
	})
	effectiveLimit := limit
	if effectiveLimit <= 0 || effectiveLimit > 1000 {
		effectiveLimit = 100
	}
	if len(entries) >= effectiveLimit {
		w.Header().Set("X-Next-Before-ID", strconv.FormatUint(entries[len(entries)-1].ID, 10))
	}
	writeJSON(w, http.StatusOK, entries)
}

func parseOptionalTimeParam(raw string) time.Time {
	if raw == "" {
		return time.Time{}
	}
	if ms, err := strconv.ParseInt(raw, 10, 64); err == nil && ms > 0 {
		return time.UnixMilli(ms).UTC()
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t.UTC()
	}
	return time.Time{}
}
