package resolver

import (
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// clientUpstreamManager lazily compiles and caches per-client CustomUpstreams sets.
// Idle clients never allocate HTTP transports or sockets until their first DNS query arrives.
// Updating resolver config or client policies increments gen and drops stale entries cleanly.
type clientUpstreamManager struct {
	gen  atomic.Uint64
	mu   sync.RWMutex
	sets map[string]*cachedClientSet
}

type cachedClientSet struct {
	gen uint64
	set *UpstreamSet
}

func newClientUpstreamManager() *clientUpstreamManager {
	return &clientUpstreamManager{
		sets: make(map[string]*cachedClientSet),
	}
}

// Invalidate clears all compiled per-client upstream sets and closes their pooled transports.
func (m *clientUpstreamManager) Invalidate() {
	m.gen.Add(1)
	m.mu.Lock()
	old := make([]*UpstreamSet, 0, len(m.sets))
	for _, entry := range m.sets {
		if entry != nil && entry.set != nil {
			old = append(old, entry.set)
		}
	}
	clear(m.sets)
	m.mu.Unlock()
	for _, set := range old {
		for _, u := range set.all {
			u.Close()
		}
	}
}

// Len returns the number of currently materialized per-client upstream sets (useful for tests/metrics).
func (m *clientUpstreamManager) Len() int {
	m.mu.RLock()
	n := len(m.sets)
	m.mu.RUnlock()
	return n
}

// GetOrCompile returns the cached UpstreamSet for lines, compiling it lazily on first use.
func (m *clientUpstreamManager) GetOrCompile(
	lines []string,
	timeout time.Duration,
	boot *BootstrapResolver,
) (*UpstreamSet, error) {
	key := canonicalUpstreamsKey(lines)
	if key == "" {
		return nil, nil
	}
	curGen := m.gen.Load()

	m.mu.RLock()
	if entry, ok := m.sets[key]; ok && entry.gen == curGen {
		m.mu.RUnlock()
		return entry.set, nil
	}
	m.mu.RUnlock()

	compiled, err := buildUpstreamSetFromLines(lines, timeout, boot)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	// Re-check generation in case an invalidation raced with compilation.
	if m.gen.Load() == curGen {
		m.sets[key] = &cachedClientSet{gen: curGen, set: compiled}
	}
	m.mu.Unlock()
	return compiled, nil
}

func canonicalUpstreamsKey(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	var b strings.Builder
	for i, l := range lines {
		s := strings.TrimSpace(l)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if i > 0 && b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(s)
	}
	return b.String()
}
