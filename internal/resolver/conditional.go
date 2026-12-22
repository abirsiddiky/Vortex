package resolver

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/vortex-dns/vortex/internal/config"
)

// priorityTier groups equal-priority upstreams for a conditional domain route.
// Lower priority numbers are tried first; upstreams within the same tier race concurrently.
type priorityTier struct {
	priority  int
	upstreams []*Upstream
}

type conditionalRoute struct {
	tiers      []priorityTier
	fallback   bool
	useDefault bool // true for AdGuard "[/example.com/]#" default-upstream override
}

// conditionalTable maps normalized lowercased domain suffixes (no trailing dot, "" for unqualified)
// to compiled priority-tiered upstream routes. Lookups are O(label count) with zero heap allocations
// for lowercased queries.
type conditionalTable struct {
	routes map[string]*conditionalRoute
}

func newConditionalTable() *conditionalTable {
	return &conditionalTable{routes: make(map[string]*conditionalRoute)}
}

func (t *conditionalTable) isEmpty() bool {
	return t == nil || len(t.routes) == 0
}

func (t *conditionalTable) addDefaultOverride(domain string) {
	key := normalizeDomainKey(domain)
	t.routes[key] = &conditionalRoute{useDefault: true}
}

func (t *conditionalTable) add(domain string, prio int, fallback bool, ups []*Upstream) {
	if len(ups) == 0 {
		return
	}
	key := normalizeDomainKey(domain)
	route, ok := t.routes[key]
	if !ok {
		route = &conditionalRoute{fallback: fallback}
		t.routes[key] = route
	} else if fallback {
		route.fallback = true
	}

	for i := range route.tiers {
		if route.tiers[i].priority == prio {
			route.tiers[i].upstreams = append(route.tiers[i].upstreams, ups...)
			return
		}
	}
	route.tiers = append(route.tiers, priorityTier{
		priority:  prio,
		upstreams: append([]*Upstream(nil), ups...),
	})
	sort.Slice(route.tiers, func(i, j int) bool {
		return route.tiers[i].priority < route.tiers[j].priority
	})
}

// Match finds the longest-suffix conditional route for qname (FQDN or bare domain).
// Returns (route, matchedDomain, true) on hit or (nil, "", false) on miss.
func (t *conditionalTable) Match(qname string) (*conditionalRoute, string, bool) {
	if t == nil || len(t.routes) == 0 {
		return nil, "", false
	}

	// Trim trailing dot(s).
	s := qname
	for len(s) > 0 && s[len(s)-1] == '.' {
		s = s[:len(s)-1]
	}

	// Zero-alloc lowercase fast path: only allocate if qname contains uppercase ASCII.
	hasUpper := false
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			hasUpper = true
			break
		}
	}
	if hasUpper {
		s = strings.ToLower(s)
	}

	if s == "" {
		if r, ok := t.routes[""]; ok {
			return r, "", true
		}
		return nil, "", false
	}

	// Walk from full domain name toward TLD (longest-suffix wins).
	cur := s
	for {
		if r, ok := t.routes[cur]; ok {
			return r, cur, true
		}
		dot := strings.IndexByte(cur, '.')
		if dot < 0 {
			break
		}
		cur = cur[dot+1:]
	}

	// Single-label unqualified hostnames (no dot) match the special "" route if configured ([//]upstream).
	if strings.IndexByte(s, '.') < 0 {
		if r, ok := t.routes[""]; ok {
			return r, "", true
		}
	}
	return nil, "", false
}

// UpstreamSet holds a compiled set of default, fallback, and conditional domain upstreams.
// Used identically for both the global resolver and lazy per-client custom upstream policies.
type UpstreamSet struct {
	defaults    []*Upstream
	fallbacks   []*Upstream
	conditional *conditionalTable
	all         []*Upstream // flattened unique list for health checks and stats
}

// ParseInlineConditional parses AdGuard-style inline domain syntax:
//
//	"[/corp.local/lan/]udp://10.0.0.1:53" -> domains=["corp.local","lan"], addr="udp://10.0.0.1:53", isCond=true
//	"[//]10.0.0.1"                        -> domains=[""], addr="10.0.0.1", isCond=true (unqualified hostnames)
//	"https://1.1.1.1/dns-query"           -> domains=nil, addr="https://1.1.1.1/dns-query", isCond=false
func ParseInlineConditional(raw string) (domains []string, addr string, isCond bool, err error) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, "[/") {
		return nil, s, false, nil
	}
	end := strings.Index(s[2:], "/]")
	if end < 0 {
		return nil, "", false, fmt.Errorf("malformed conditional upstream syntax %q (missing '/]')", raw)
	}
	domPart := s[2 : 2+end]
	addr = strings.TrimSpace(s[2+end+2:])
	if addr == "" {
		return nil, "", false, fmt.Errorf("missing upstream address in %q", raw)
	}

	if domPart == "" {
		// "[//]upstream" targets unqualified single-label hostnames.
		return []string{""}, addr, true, nil
	}

	parts := strings.Split(domPart, "/")
	domains = make([]string, 0, len(parts))
	for _, p := range parts {
		norm := normalizeDomainKey(p)
		domains = append(domains, norm)
	}
	return domains, addr, true, nil
}

// buildUpstreamSet compiles default, fallback, and conditional upstream configs into an UpstreamSet.
func buildUpstreamSet(
	upstreams []config.UpstreamConfig,
	fallbacks []config.UpstreamConfig,
	conditionals []config.ConditionalUpstreamConfig,
	timeout time.Duration,
	boot *BootstrapResolver,
) (*UpstreamSet, error) {
	set := &UpstreamSet{
		conditional: newConditionalTable(),
	}

	// 1. Parse primary upstreams (supporting AdGuard-style inline "[/domain/]addr" and "[/domain/]#" entries).
	for _, uc := range upstreams {
		if !uc.IsEnabled() {
			continue
		}
		domains, addr, isCond, err := ParseInlineConditional(uc.Address)
		if err != nil {
			return nil, err
		}
		if len(uc.Domains) > 0 {
			domains = append(domains, uc.Domains...)
			isCond = true
		}
		if isCond && addr == "#" {
			for _, d := range domains {
				set.conditional.addDefaultOverride(d)
			}
			continue
		}
		resolvedCfg := uc
		resolvedCfg.Address = addr
		resolvedCfg.Domains = domains
		if resolvedCfg.Name == "" {
			resolvedCfg.Name = uc.Address
		}
		up, err := NewUpstreamWithBootstrap(resolvedCfg, timeout, boot)
		if err != nil {
			return nil, fmt.Errorf("upstream %s: %w", uc.Address, err)
		}
		set.all = append(set.all, up)
		if isCond {
			for _, d := range domains {
				set.conditional.add(d, uc.Priority, false, []*Upstream{up})
			}
		} else {
			set.defaults = append(set.defaults, up)
		}
	}

	// 2. Parse structured conditional upstreams with priority tiers.
	for _, cc := range conditionals {
		// Group upstreams within this rule by effective priority (upstream.Priority overrides rule.Priority if non-zero).
		byPrio := make(map[int][]*Upstream)
		for _, uc := range cc.Upstreams {
			up, err := NewUpstreamWithBootstrap(uc, timeout, boot)
			if err != nil {
				return nil, fmt.Errorf("conditional upstream %s: %w", uc.Address, err)
			}
			set.all = append(set.all, up)
			prio := cc.Priority
			if uc.Priority != 0 {
				prio = uc.Priority
			}
			byPrio[prio] = append(byPrio[prio], up)
		}
		for _, d := range cc.Domains {
			for prio, list := range byPrio {
				set.conditional.add(d, prio, cc.Fallback, list)
			}
		}
	}

	// 3. Parse fallback upstreams.
	for _, uc := range fallbacks {
		if !uc.IsEnabled() {
			continue
		}
		up, err := NewUpstreamWithBootstrap(uc, timeout, boot)
		if err != nil {
			return nil, fmt.Errorf("fallback upstream %s: %w", uc.Address, err)
		}
		set.fallbacks = append(set.fallbacks, up)
		set.all = append(set.all, up)
	}

	return set, nil
}

// buildUpstreamSetFromLines compiles raw string upstream specs (used for per-client CustomUpstreams).
func buildUpstreamSetFromLines(lines []string, timeout time.Duration, boot *BootstrapResolver) (*UpstreamSet, error) {
	configs := make([]config.UpstreamConfig, 0, len(lines))
	for _, line := range lines {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		configs = append(configs, config.UpstreamConfig{Address: s})
	}
	return buildUpstreamSet(configs, nil, nil, timeout, boot)
}

func normalizeDomainKey(domain string) string {
	d := strings.ToLower(strings.TrimSpace(domain))
	d = strings.TrimPrefix(d, "*.")
	d = strings.TrimPrefix(d, ".")
	d = strings.TrimSuffix(d, ".")
	return d
}
