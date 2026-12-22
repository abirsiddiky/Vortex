package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/vortex-dns/vortex/internal/config"
	"github.com/vortex-dns/vortex/internal/resolver"
	"github.com/vortex-dns/vortex/internal/store"
)

const settingUpstreamsConfig = "upstreams_config_v1"

type persistedUpstreams struct {
	Upstreams    []config.UpstreamConfig `json:"upstreams"`
	Fallbacks    []config.UpstreamConfig `json:"fallbacks"`
	BootstrapDNS []string                `json:"bootstrap_dns"`
}

// UpstreamView combines persisted upstream configuration with live health and race metrics.
type UpstreamView struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Address     string   `json:"address"`
	Protocol    string   `json:"protocol"`
	Enabled     bool     `json:"enabled"`
	Domains     []string `json:"domains,omitempty"`
	BootstrapIP string   `json:"bootstrap_ip,omitempty"`
	Priority    int      `json:"priority,omitempty"`
	Healthy     bool     `json:"healthy"`
	AvgRTTMs    float64  `json:"avg_rtt_ms"`
	Queries     uint64   `json:"queries"`
	Won         uint64   `json:"won"`
	Cancelled   uint64   `json:"cancelled"`
	Errors      uint64   `json:"errors"`
	LastError   string   `json:"last_error,omitempty"`
	LastCheck   string   `json:"last_check,omitempty"`
}

// LoadPersistedUpstreams overlays saved SQLite upstream, fallback, and bootstrap settings
// onto cfg.Resolver at startup so UI/API edits survive server restarts.
func LoadPersistedUpstreams(ctx context.Context, st store.ConfigStore, cfg *config.Config) {
	if st == nil || cfg == nil {
		return
	}
	raw, err := st.GetSetting(ctx, settingUpstreamsConfig)
	if err != nil || strings.TrimSpace(raw) == "" {
		ensureUpstreamDefaults(&cfg.Resolver)
		return
	}
	var saved persistedUpstreams
	if err := json.Unmarshal([]byte(raw), &saved); err != nil {
		ensureUpstreamDefaults(&cfg.Resolver)
		return
	}
	if saved.Upstreams != nil {
		cfg.Resolver.Upstreams = saved.Upstreams
	}
	if saved.Fallbacks != nil {
		cfg.Resolver.FallbackUpstreams = saved.Fallbacks
	}
	if len(saved.BootstrapDNS) > 0 {
		cfg.Resolver.BootstrapDNS = saved.BootstrapDNS
	}
	ensureUpstreamDefaults(&cfg.Resolver)
}

func ensureUpstreamDefaults(rc *config.ResolverConfig) {
	used := make(map[string]struct{}, len(rc.Upstreams)+len(rc.FallbackUpstreams))
	for i := range rc.Upstreams {
		normalizeUpstreamConfig(&rc.Upstreams[i], used, fmt.Sprintf("up-%d", i+1))
	}
	for i := range rc.FallbackUpstreams {
		normalizeUpstreamConfig(&rc.FallbackUpstreams[i], used, fmt.Sprintf("fb-%d", i+1))
	}
	if len(rc.BootstrapDNS) == 0 {
		rc.BootstrapDNS = []string{"1.1.1.1:53", "9.9.9.9:53"}
	}
}

func normalizeUpstreamConfig(uc *config.UpstreamConfig, used map[string]struct{}, fallbackID string) {
	if uc.ID == "" {
		uc.ID = fallbackID
	}
	for {
		if _, dup := used[uc.ID]; !dup {
			break
		}
		uc.ID = newUpstreamID()
	}
	used[uc.ID] = struct{}{}
	if uc.Enabled == nil {
		t := true
		uc.Enabled = &t
	}
	if parsed, err := resolver.ParseUpstreamAddress(uc.Address); err == nil {
		uc.Protocol = parsed.Protocol
		if len(uc.Domains) == 0 && len(parsed.Domains) > 0 {
			uc.Domains = parsed.Domains
		}
	}
	if strings.TrimSpace(uc.Name) == "" {
		uc.Name = uc.Address
	}
}

func newUpstreamID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "up-" + hex.EncodeToString(b[:])
}

func (s *Server) persistAndReloadUpstreamsLocked(ctx context.Context) error {
	ensureUpstreamDefaults(&s.deps.Config.Resolver)
	if err := s.deps.Resolver.UpdateConfig(s.deps.Config.Resolver); err != nil {
		return err
	}
	if s.deps.Store != nil {
		payload := persistedUpstreams{
			Upstreams:    s.deps.Config.Resolver.Upstreams,
			Fallbacks:    s.deps.Config.Resolver.FallbackUpstreams,
			BootstrapDNS: s.deps.Config.Resolver.BootstrapDNS,
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		if err := s.deps.Store.SetSetting(ctx, settingUpstreamsConfig, string(raw)); err != nil {
			return err
		}
	}
	go s.deps.Resolver.ProbeAllNow(context.Background())
	return nil
}

func countActiveGlobalDefaults(ups []config.UpstreamConfig) int {
	n := 0
	for _, u := range ups {
		if !u.IsEnabled() {
			continue
		}
		parsed, err := resolver.ParseUpstreamAddress(u.Address)
		if err != nil {
			continue
		}
		if len(parsed.Domains) == 0 && len(u.Domains) == 0 && !parsed.IsDefaultRef {
			n++
		}
	}
	return n
}

func countActiveFallbacks(fbs []config.UpstreamConfig) int {
	n := 0
	for _, u := range fbs {
		if u.IsEnabled() {
			n++
		}
	}
	return n
}

func (s *Server) buildUpstreamsResponseLocked() map[string]any {
	ensureUpstreamDefaults(&s.deps.Config.Resolver)
	live := s.deps.Resolver.UpstreamStats()
	byID := make(map[string]resolver.UpstreamStats, len(live))
	byAddr := make(map[string]resolver.UpstreamStats, len(live))
	for _, st := range live {
		if st.ID != "" {
			byID[st.ID] = st
		}
		byAddr[st.Address] = st
	}

	buildList := func(cfgs []config.UpstreamConfig) []UpstreamView {
		out := make([]UpstreamView, 0, len(cfgs))
		for _, c := range cfgs {
			view := UpstreamView{
				ID:          c.ID,
				Name:        c.Name,
				Address:     c.Address,
				Protocol:    c.Protocol,
				Enabled:     c.IsEnabled(),
				Domains:     c.Domains,
				BootstrapIP: c.BootstrapIP,
				Priority:    c.Priority,
			}
			if parsed, err := resolver.ParseUpstreamAddress(c.Address); err == nil {
				view.Protocol = parsed.Protocol
				if len(view.Domains) == 0 && len(parsed.Domains) > 0 {
					view.Domains = parsed.Domains
				}
			}
			if view.Enabled {
				if st, ok := byID[c.ID]; ok {
					applyStatsToView(&view, st)
				} else if st, ok := byAddr[c.Address]; ok {
					applyStatsToView(&view, st)
				} else if view.Protocol == "default" {
					view.Healthy = true
				}
			}
			out = append(out, view)
		}
		return out
	}

	return map[string]any{
		"upstreams":     buildList(s.deps.Config.Resolver.Upstreams),
		"fallbacks":     buildList(s.deps.Config.Resolver.FallbackUpstreams),
		"bootstrap_dns": append([]string(nil), s.deps.Config.Resolver.BootstrapDNS...),
		"mode":          s.deps.Config.Resolver.Mode,
		"strategy":      s.deps.Config.Resolver.Strategy,
	}
}

func applyStatsToView(v *UpstreamView, st resolver.UpstreamStats) {
	v.Healthy = st.Healthy
	v.AvgRTTMs = st.AvgRTTMs
	v.Queries = st.Queries
	v.Won = st.Won
	v.Cancelled = st.Cancelled
	v.Errors = st.Errors
	v.LastError = st.LastError
	v.LastCheck = st.LastCheck
	if st.Protocol != "" {
		v.Protocol = st.Protocol
	}
}

func (s *Server) handleListUpstreams(w http.ResponseWriter, r *http.Request) {
	s.cfgMu.Lock()
	resp := s.buildUpstreamsResponseLocked()
	s.cfgMu.Unlock()
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleCreateUpstream(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name        string   `json:"name"`
		Address     string   `json:"address"`
		Enabled     *bool    `json:"enabled"`
		Domains     []string `json:"domains"`
		BootstrapIP string   `json:"bootstrap_ip"`
		Priority    int      `json:"priority"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	parsed, err := resolver.ParseUpstreamAddress(body.Address)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.BootstrapIP != "" {
		if _, err := netip.ParseAddr(strings.TrimSpace(body.BootstrapIP)); err != nil {
			writeError(w, http.StatusBadRequest, "bootstrap_ip must be a valid IP address")
			return
		}
	}

	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		name = strings.TrimSpace(body.Address)
	}
	domains := parsed.Domains
	if len(body.Domains) > 0 {
		domains = body.Domains
	}

	uc := config.UpstreamConfig{
		ID:          newUpstreamID(),
		Name:        name,
		Address:     strings.TrimSpace(body.Address),
		Protocol:    parsed.Protocol,
		Enabled:     &enabled,
		Domains:     domains,
		BootstrapIP: strings.TrimSpace(body.BootstrapIP),
		Priority:    body.Priority,
	}

	s.cfgMu.Lock()
	prev := append([]config.UpstreamConfig(nil), s.deps.Config.Resolver.Upstreams...)
	s.deps.Config.Resolver.Upstreams = append(s.deps.Config.Resolver.Upstreams, uc)
	if err := s.persistAndReloadUpstreamsLocked(r.Context()); err != nil {
		s.deps.Config.Resolver.Upstreams = prev
		s.cfgMu.Unlock()
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	resp := s.buildUpstreamsResponseLocked()
	s.cfgMu.Unlock()

	writeJSON(w, http.StatusCreated, map[string]any{
		"upstream": uc,
		"state":    resp,
	})
}

func (s *Server) handlePatchUpstream(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "upstream id is required")
		return
	}
	var patch struct {
		Name        *string   `json:"name"`
		Address     *string   `json:"address"`
		Enabled     *bool     `json:"enabled"`
		Domains     *[]string `json:"domains"`
		BootstrapIP *string   `json:"bootstrap_ip"`
		Priority    *int      `json:"priority"`
	}
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	s.cfgMu.Lock()
	ensureUpstreamDefaults(&s.deps.Config.Resolver)
	idx := -1
	for i := range s.deps.Config.Resolver.Upstreams {
		if s.deps.Config.Resolver.Upstreams[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		s.cfgMu.Unlock()
		writeError(w, http.StatusNotFound, "upstream not found")
		return
	}

	prev := append([]config.UpstreamConfig(nil), s.deps.Config.Resolver.Upstreams...)
	cur := s.deps.Config.Resolver.Upstreams[idx]

	if patch.Address != nil {
		parsed, err := resolver.ParseUpstreamAddress(*patch.Address)
		if err != nil {
			s.cfgMu.Unlock()
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		cur.Address = strings.TrimSpace(*patch.Address)
		cur.Protocol = parsed.Protocol
		cur.Domains = parsed.Domains
	}
	if patch.Name != nil && strings.TrimSpace(*patch.Name) != "" {
		cur.Name = strings.TrimSpace(*patch.Name)
	}
	if patch.Domains != nil {
		cur.Domains = *patch.Domains
	}
	if patch.BootstrapIP != nil {
		bp := strings.TrimSpace(*patch.BootstrapIP)
		if bp != "" {
			if _, err := netip.ParseAddr(bp); err != nil {
				s.cfgMu.Unlock()
				writeError(w, http.StatusBadRequest, "bootstrap_ip must be a valid IP address")
				return
			}
		}
		cur.BootstrapIP = bp
	}
	if patch.Priority != nil {
		cur.Priority = *patch.Priority
	}
	if patch.Enabled != nil {
		en := *patch.Enabled
		cur.Enabled = &en
	}

	s.deps.Config.Resolver.Upstreams[idx] = cur
	if countActiveGlobalDefaults(s.deps.Config.Resolver.Upstreams) == 0 &&
		countActiveFallbacks(s.deps.Config.Resolver.FallbackUpstreams) == 0 {
		s.deps.Config.Resolver.Upstreams = prev
		s.cfgMu.Unlock()
		writeError(w, http.StatusBadRequest, "cannot disable the last enabled default upstream unless a fallback upstream is configured")
		return
	}

	if err := s.persistAndReloadUpstreamsLocked(r.Context()); err != nil {
		s.deps.Config.Resolver.Upstreams = prev
		s.cfgMu.Unlock()
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	resp := s.buildUpstreamsResponseLocked()
	s.cfgMu.Unlock()
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleDeleteUpstream(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "upstream id is required")
		return
	}

	s.cfgMu.Lock()
	ensureUpstreamDefaults(&s.deps.Config.Resolver)
	idx := -1
	for i := range s.deps.Config.Resolver.Upstreams {
		if s.deps.Config.Resolver.Upstreams[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		s.cfgMu.Unlock()
		writeError(w, http.StatusNotFound, "upstream not found")
		return
	}

	prev := append([]config.UpstreamConfig(nil), s.deps.Config.Resolver.Upstreams...)
	next := make([]config.UpstreamConfig, 0, len(prev)-1)
	next = append(next, prev[:idx]...)
	next = append(next, prev[idx+1:]...)

	if countActiveGlobalDefaults(next) == 0 && countActiveFallbacks(s.deps.Config.Resolver.FallbackUpstreams) == 0 {
		s.cfgMu.Unlock()
		writeError(w, http.StatusBadRequest, "cannot delete the last enabled default upstream unless a fallback upstream is configured")
		return
	}

	s.deps.Config.Resolver.Upstreams = next
	if err := s.persistAndReloadUpstreamsLocked(r.Context()); err != nil {
		s.deps.Config.Resolver.Upstreams = prev
		s.cfgMu.Unlock()
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	resp := s.buildUpstreamsResponseLocked()
	s.cfgMu.Unlock()
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleTestUpstream(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Address string `json:"address"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	res := s.deps.Resolver.TestUpstream(r.Context(), body.Address)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSetBootstrapUpstreams(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Servers []string `json:"servers"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if len(body.Servers) == 0 {
		writeError(w, http.StatusBadRequest, "at least one plain-IP bootstrap DNS server is required")
		return
	}
	normalized := make([]string, 0, len(body.Servers))
	for _, raw := range body.Servers {
		addr, err := validatePlainBootstrapIP(raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid bootstrap server %q: %v", raw, err))
			return
		}
		normalized = append(normalized, addr)
	}

	s.cfgMu.Lock()
	prev := append([]string(nil), s.deps.Config.Resolver.BootstrapDNS...)
	s.deps.Config.Resolver.BootstrapDNS = normalized
	if err := s.persistAndReloadUpstreamsLocked(r.Context()); err != nil {
		s.deps.Config.Resolver.BootstrapDNS = prev
		s.cfgMu.Unlock()
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	resp := s.buildUpstreamsResponseLocked()
	s.cfgMu.Unlock()
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleSetFallbackUpstreams(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Fallbacks []config.UpstreamConfig `json:"fallbacks"`
		Lines     []string                `json:"lines"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	var parsedList []config.UpstreamConfig
	if len(body.Lines) > 0 {
		for i, line := range body.Lines {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			p, err := resolver.ParseUpstreamAddress(line)
			if err != nil {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("line %d (%s): %v", i+1, line, err))
				return
			}
			en := true
			parsedList = append(parsedList, config.UpstreamConfig{
				ID:       newUpstreamID(),
				Name:     line,
				Address:  line,
				Protocol: p.Protocol,
				Enabled:  &en,
			})
		}
	} else {
		for i, uc := range body.Fallbacks {
			p, err := resolver.ParseUpstreamAddress(uc.Address)
			if err != nil {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("fallback %d (%s): %v", i+1, uc.Address, err))
				return
			}
			if uc.ID == "" {
				uc.ID = newUpstreamID()
			}
			if uc.Name == "" {
				uc.Name = uc.Address
			}
			if uc.Enabled == nil {
				en := true
				uc.Enabled = &en
			}
			uc.Protocol = p.Protocol
			parsedList = append(parsedList, uc)
		}
	}

	s.cfgMu.Lock()
	if countActiveGlobalDefaults(s.deps.Config.Resolver.Upstreams) == 0 && countActiveFallbacks(parsedList) == 0 {
		s.cfgMu.Unlock()
		writeError(w, http.StatusBadRequest, "cannot remove all fallbacks while no primary default upstream is enabled")
		return
	}
	prev := append([]config.UpstreamConfig(nil), s.deps.Config.Resolver.FallbackUpstreams...)
	s.deps.Config.Resolver.FallbackUpstreams = parsedList
	if err := s.persistAndReloadUpstreamsLocked(r.Context()); err != nil {
		s.deps.Config.Resolver.FallbackUpstreams = prev
		s.cfgMu.Unlock()
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	resp := s.buildUpstreamsResponseLocked()
	s.cfgMu.Unlock()
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleBulkUpstreams(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Lines []string `json:"lines"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	var parsedList []config.UpstreamConfig
	for i, raw := range body.Lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		p, err := resolver.ParseUpstreamAddress(line)
		if err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("line %d (%s): %v", i+1, line, err))
			return
		}
		en := true
		parsedList = append(parsedList, config.UpstreamConfig{
			ID:       newUpstreamID(),
			Name:     line,
			Address:  line,
			Protocol: p.Protocol,
			Enabled:  &en,
			Domains:  p.Domains,
		})
	}

	s.cfgMu.Lock()
	if countActiveGlobalDefaults(parsedList) == 0 && countActiveFallbacks(s.deps.Config.Resolver.FallbackUpstreams) == 0 {
		s.cfgMu.Unlock()
		writeError(w, http.StatusBadRequest, "at least one default upstream (or fallback upstream) must remain enabled")
		return
	}
	prev := append([]config.UpstreamConfig(nil), s.deps.Config.Resolver.Upstreams...)
	s.deps.Config.Resolver.Upstreams = parsedList
	if err := s.persistAndReloadUpstreamsLocked(r.Context()); err != nil {
		s.deps.Config.Resolver.Upstreams = prev
		s.cfgMu.Unlock()
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	resp := s.buildUpstreamsResponseLocked()
	s.cfgMu.Unlock()
	writeJSON(w, http.StatusOK, resp)
}

func validatePlainBootstrapIP(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("empty address")
	}
	s = strings.TrimPrefix(s, "udp://")
	if ip, err := netip.ParseAddr(s); err == nil {
		return net.JoinHostPort(ip.Unmap().String(), "53"), nil
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return "", errors.New("must be an IP or IP:port")
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return "", errors.New("bootstrap server must be a plain IP address, not a hostname")
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return "", errors.New("invalid port")
	}
	return net.JoinHostPort(ip.Unmap().String(), port), nil
}
