package resolver

import (
	"math"
	"math/rand/v2"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const (
	defaultNSCacheMaxEntries = 16384
	defaultSpeedDecaySec     = 60.0
	timeoutPenaltyUs         = 1_000_000.0 // 1s penalty for timed-out / failing NS
	defaultInitialRTTUs      = 50_000.0    // 50ms neutral prior for unmeasured NS
	maxSpeedEntries          = 32768
)

// DelegationEntry caches parent-side delegation NS and child-side authoritative NS
// separately so a broken child NS set can fall back cleanly to the saved parent NS set.
type DelegationEntry struct {
	Zone      string
	ParentNS  []string            // lowercased FQDNs from parent referral
	ChildNS   []string            // lowercased FQDNs from child authoritative apex
	Glue      map[string][]string // lowercased NS FQDN -> []"ip:port"
	ExpiresAt int64               // unix seconds
}

type glueEntry struct {
	addrs     []string
	expiresAt int64
}

// NSCache stores recursive delegation cuts (PARENT_NS vs CHILD_NS) and glue addresses
// so iterative queries start from the deepest known zone cut instead of root hints.
type NSCache struct {
	mu          sync.RWMutex
	delegations map[string]*DelegationEntry
	glue        map[string]glueEntry
	maxEntries  int
}

// NewNSCache creates a bounded delegation and glue cache.
func NewNSCache(maxEntries int) *NSCache {
	if maxEntries <= 0 {
		maxEntries = defaultNSCacheMaxEntries
	}
	return &NSCache{
		delegations: make(map[string]*DelegationEntry, 256),
		glue:        make(map[string]glueEntry, 512),
		maxEntries:  maxEntries,
	}
}

// LookupDeepest walks labels from targetName up toward "." and returns the deepest
// non-expired cached delegation zone cut.
func (c *NSCache) LookupDeepest(targetName string, now time.Time) (string, *DelegationEntry, bool) {
	z, del, _, ok := c.LookupDeepestWithGrace(targetName, now, 0)
	return z, del, ok
}

// LookupDeepestWithGrace walks labels from targetName up toward "." and returns the deepest
// cached delegation cut. When grace > 0 (used during background prefetch), recently expired
// delegations within grace are still returned with staleReuse=true so prefetch can query the
// authoritative servers directly without re-walking from root hints.
func (c *NSCache) LookupDeepestWithGrace(targetName string, now time.Time, grace time.Duration) (string, *DelegationEntry, bool, bool) {
	nowSec := now.Unix()
	graceSec := int64(grace.Seconds())
	cur := strings.ToLower(dns.Fqdn(targetName))

	c.mu.RLock()
	defer c.mu.RUnlock()

	for {
		if e, ok := c.delegations[cur]; ok {
			if e.ExpiresAt > nowSec {
				return cur, cloneDelegation(e), false, true
			}
			if graceSec > 0 && nowSec-e.ExpiresAt <= graceSec {
				return cur, cloneDelegation(e), true, true
			}
		}
		if cur == "." {
			return "", nil, false, false
		}
		idx := strings.IndexByte(cur, '.')
		if idx < 0 || idx == len(cur)-1 {
			cur = "."
		} else {
			cur = cur[idx+1:]
		}
	}
}

// StoreParentDelegation records a parent-side NS referral and any in-bailiwick glue records.
func (c *NSCache) StoreParentDelegation(zone string, nsNames []string, glue map[string][]string, ttl uint32, now time.Time) {
	if len(nsNames) == 0 || ttl == 0 {
		return
	}
	if ttl > 86400 {
		ttl = 86400
	}
	z := strings.ToLower(dns.Fqdn(zone))
	exp := now.Unix() + int64(ttl)

	c.mu.Lock()
	defer c.mu.Unlock()
	c.maybePruneLocked(now.Unix())

	e, ok := c.delegations[z]
	if !ok {
		e = &DelegationEntry{Zone: z, Glue: make(map[string][]string)}
		c.delegations[z] = e
	}
	e.ParentNS = normalizeNameSlice(nsNames)
	if exp > e.ExpiresAt || e.ExpiresAt <= now.Unix() {
		e.ExpiresAt = exp
	}
	for host, addrs := range glue {
		h := strings.ToLower(dns.Fqdn(host))
		cp := append([]string(nil), addrs...)
		e.Glue[h] = cp
		c.glue[h] = glueEntry{addrs: cp, expiresAt: exp}
	}
}

// StoreChildNS records authoritative apex NS records while preserving any saved ParentNS fallback.
func (c *NSCache) StoreChildNS(zone string, nsNames []string, glue map[string][]string, ttl uint32, now time.Time) {
	if len(nsNames) == 0 || ttl == 0 {
		return
	}
	if ttl > 86400 {
		ttl = 86400
	}
	z := strings.ToLower(dns.Fqdn(zone))
	exp := now.Unix() + int64(ttl)

	c.mu.Lock()
	defer c.mu.Unlock()
	c.maybePruneLocked(now.Unix())

	e, ok := c.delegations[z]
	if !ok {
		e = &DelegationEntry{Zone: z, Glue: make(map[string][]string)}
		c.delegations[z] = e
	}
	e.ChildNS = normalizeNameSlice(nsNames)
	e.ExpiresAt = exp
	for host, addrs := range glue {
		h := strings.ToLower(dns.Fqdn(host))
		cp := append([]string(nil), addrs...)
		e.Glue[h] = cp
		c.glue[h] = glueEntry{addrs: cp, expiresAt: exp}
	}
}

// StoreGlue caches resolved IP addresses for an out-of-bailiwick nameserver hostname.
func (c *NSCache) StoreGlue(host string, addrs []string, ttl uint32, now time.Time) {
	if len(addrs) == 0 || ttl == 0 {
		return
	}
	if ttl > 86400 {
		ttl = 86400
	}
	h := strings.ToLower(dns.Fqdn(host))
	exp := now.Unix() + int64(ttl)

	c.mu.Lock()
	defer c.mu.Unlock()
	c.maybePruneLocked(now.Unix())
	c.glue[h] = glueEntry{addrs: append([]string(nil), addrs...), expiresAt: exp}
}

// LookupGlue returns cached IP:port addresses for a nameserver hostname.
func (c *NSCache) LookupGlue(host string, now time.Time) ([]string, bool) {
	h := strings.ToLower(dns.Fqdn(host))
	c.mu.RLock()
	g, ok := c.glue[h]
	c.mu.RUnlock()
	if !ok || g.expiresAt <= now.Unix() || len(g.addrs) == 0 {
		return nil, false
	}
	return append([]string(nil), g.addrs...), true
}

// Len returns the total cached delegation entries.
func (c *NSCache) Len() int {
	c.mu.RLock()
	n := len(c.delegations)
	c.mu.RUnlock()
	return n
}

// Flush clears all cached delegations and glue.
func (c *NSCache) Flush() {
	c.mu.Lock()
	c.delegations = make(map[string]*DelegationEntry, 256)
	c.glue = make(map[string]glueEntry, 512)
	c.mu.Unlock()
}

func (c *NSCache) maybePruneLocked(nowSec int64) {
	if len(c.delegations) < c.maxEntries && len(c.glue) < c.maxEntries*2 {
		return
	}
	for k, e := range c.delegations {
		if e.ExpiresAt <= nowSec {
			delete(c.delegations, k)
		}
	}
	for k, g := range c.glue {
		if g.expiresAt <= nowSec {
			delete(c.glue, k)
		}
	}
	// If still over budget, evict arbitrary slice to keep memory strictly bounded.
	if len(c.delegations) >= c.maxEntries {
		drop := len(c.delegations) / 4
		for k := range c.delegations {
			delete(c.delegations, k)
			drop--
			if drop <= 0 {
				break
			}
		}
	}
	if len(c.glue) >= c.maxEntries*2 {
		drop := len(c.glue) / 4
		for k := range c.glue {
			delete(c.glue, k)
			drop--
			if drop <= 0 {
				break
			}
		}
	}
}

func cloneDelegation(e *DelegationEntry) *DelegationEntry {
	cp := &DelegationEntry{
		Zone:      e.Zone,
		ParentNS:  append([]string(nil), e.ParentNS...),
		ChildNS:   append([]string(nil), e.ChildNS...),
		Glue:      make(map[string][]string, len(e.Glue)),
		ExpiresAt: e.ExpiresAt,
	}
	for k, v := range e.Glue {
		cp.Glue[k] = append([]string(nil), v...)
	}
	return cp
}

func normalizeNameSlice(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		n := strings.ToLower(dns.Fqdn(s))
		if _, dup := seen[n]; !dup {
			seen[n] = struct{}{}
			out = append(out, n)
		}
	}
	return out
}

// --- Lazy Decaying EWMA Nameserver Speed Tracker ---

type decayingSample struct {
	ewmaUs    float64
	updatedAt int64 // unix nanos
}

// DecayingSpeedTable tracks per-nameserver-IP RTT using an exponentially decaying EWMA.
// Stored RTTs decay smoothly toward zero over tau=60s on read so previously slow or
// timed-out servers naturally get re-probed without permanent starvation.
type DecayingSpeedTable struct {
	mu       sync.RWMutex
	entries  map[string]decayingSample
	decaySec float64
}

// NewDecayingSpeedTable creates a speed table with the given exponential decay constant (default 60s).
func NewDecayingSpeedTable(decaySec float64) *DecayingSpeedTable {
	if decaySec <= 0 {
		decaySec = defaultSpeedDecaySec
	}
	return &DecayingSpeedTable{
		entries:  make(map[string]decayingSample, 256),
		decaySec: decaySec,
	}
}

// Get returns the current decayed EWMA RTT in microseconds for addr.
func (t *DecayingSpeedTable) Get(addr string, now time.Time) float64 {
	t.mu.RLock()
	s, ok := t.entries[addr]
	t.mu.RUnlock()
	if !ok {
		return defaultInitialRTTUs
	}
	dt := float64(now.UnixNano()-s.updatedAt) / 1e9
	if dt <= 0 {
		return s.ewmaUs
	}
	return s.ewmaUs * math.Exp(-dt/t.decaySec)
}

// Submit updates addr's EWMA with a newly measured RTT (alpha = 0.25).
func (t *DecayingSpeedTable) Submit(addr string, rtt time.Duration, now time.Time) {
	us := float64(rtt.Microseconds())
	if us < 1 {
		us = 1
	}
	t.submitUs(addr, us, now)
}

// Penalize applies a timeout/failure penalty to addr so faster peers are preferred immediately.
func (t *DecayingSpeedTable) Penalize(addr string, now time.Time) {
	t.submitUs(addr, timeoutPenaltyUs, now)
}

func (t *DecayingSpeedTable) submitUs(addr string, sampleUs float64, now time.Time) {
	nowNano := now.UnixNano()
	t.mu.Lock()
	defer t.mu.Unlock()

	if len(t.entries) >= maxSpeedEntries {
		// Evict stale entries older than 10 minutes
		cutoff := now.Add(-10 * time.Minute).UnixNano()
		for k, v := range t.entries {
			if v.updatedAt < cutoff {
				delete(t.entries, k)
			}
		}
	}

	s, ok := t.entries[addr]
	if !ok {
		t.entries[addr] = decayingSample{ewmaUs: sampleUs, updatedAt: nowNano}
		return
	}
	// Blend decayed historical RTT with new measurement.
	dt := float64(nowNano-s.updatedAt) / 1e9
	prev := s.ewmaUs
	if dt > 0 {
		prev *= math.Exp(-dt / t.decaySec)
	}
	next := prev*0.75 + sampleUs*0.25
	t.entries[addr] = decayingSample{ewmaUs: next, updatedAt: nowNano}
}

// RankServers returns a deduplicated copy of addrs shuffled for tie-breaking and
// stable-sorted by ascending decayed EWMA RTT.
func (t *DecayingSpeedTable) RankServers(addrs []string, now time.Time) []string {
	if len(addrs) <= 1 {
		return append([]string(nil), addrs...)
	}
	type scored struct {
		addr string
		rtt  float64
	}
	seen := make(map[string]struct{}, len(addrs))
	items := make([]scored, 0, len(addrs))
	for _, a := range addrs {
		if _, dup := seen[a]; dup {
			continue
		}
		seen[a] = struct{}{}
		items = append(items, scored{addr: a, rtt: t.Get(a, now)})
	}
	// Shuffle first so servers with identical scores (e.g. unmeasured priors) share load evenly.
	rand.Shuffle(len(items), func(i, j int) { items[i], items[j] = items[j], items[i] })
	sort.SliceStable(items, func(i, j int) bool {
		return items[i].rtt < items[j].rtt
	})
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.addr
	}
	return out
}

// Len returns the number of tracked server IPs.
func (t *DecayingSpeedTable) Len() int {
	t.mu.RLock()
	n := len(t.entries)
	t.mu.RUnlock()
	return n
}
