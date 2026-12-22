package security

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/config"
)

const rateShards = 64

type tokenBucket struct {
	tokens   float64
	lastNano int64
}

type rateShard struct {
	mu      sync.Mutex
	buckets map[netip.Addr]*tokenBucket
}

type rrlKey struct {
	prefix netip.Prefix
	qname  string
	rcode  int
}

type rrlBucket struct {
	count    int
	dropped  int
	windowAt int64 // unix second
}

type rrlShard struct {
	mu      sync.Mutex
	buckets map[rrlKey]*rrlBucket
}

type secSnapshot struct {
	allowCIDRs             []netip.Prefix
	denyCIDRs              []netip.Prefix
	rateLimitQPS           float64
	rateLimitBurst         float64
	rrlEnabled             bool
	rrlResponsesPerSec     int
	rrlSlip                int
	dnsRebindingProtection bool
	rebindingAllowDomains  []string
	refuseAnyUDP           bool
}

// Guard enforces client ACLs, per-IP token-bucket rate limiting, Response Rate Limiting (RRL),
// UDP ANY amplification protection, and DNS rebinding protection.
type Guard struct {
	snap atomic.Pointer[secSnapshot]

	rateShards [rateShards]rateShard
	rrlShards  [rateShards]rrlShard
}

// New creates a security Guard from configuration.
func New(cfg config.SecurityConfig) *Guard {
	g := &Guard{}
	for i := range g.rateShards {
		g.rateShards[i].buckets = make(map[netip.Addr]*tokenBucket, 64)
		g.rrlShards[i].buckets = make(map[rrlKey]*rrlBucket, 64)
	}
	g.UpdateConfig(cfg)
	return g
}

// UpdateConfig atomically swaps security policies without dropping traffic.
func (g *Guard) UpdateConfig(cfg config.SecurityConfig) {
	s := &secSnapshot{
		allowCIDRs:             parsePrefixes(cfg.AllowCIDRs),
		denyCIDRs:              parsePrefixes(cfg.DenyCIDRs),
		rateLimitQPS:           cfg.RateLimitQPS,
		rateLimitBurst:         float64(cfg.RateLimitBurst),
		rrlEnabled:             cfg.RRLEnabled,
		rrlResponsesPerSec:     cfg.RRLResponsesPerSec,
		rrlSlip:                cfg.RRLSlip,
		dnsRebindingProtection: cfg.DNSRebindingProtection,
		refuseAnyUDP:           cfg.RefuseAnyUDP,
	}
	if s.rateLimitBurst < 1 && s.rateLimitQPS > 0 {
		s.rateLimitBurst = s.rateLimitQPS * 2
	}
	for _, d := range cfg.RebindingAllowDomains {
		clean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
		if clean != "" {
			s.rebindingAllowDomains = append(s.rebindingAllowDomains, clean)
		}
	}
	g.snap.Store(s)
}

// StartCleanupLoop periodically evicts idle rate-limit and RRL buckets to prevent memory growth.
func (g *Guard) StartCleanupLoop(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(2 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				cutoffNano := time.Now().Add(-2 * time.Minute).UnixNano()
				cutoffSec := time.Now().Add(-30 * time.Second).Unix()
				for i := range g.rateShards {
					sh := &g.rateShards[i]
					sh.mu.Lock()
					for k, b := range sh.buckets {
						if b.lastNano < cutoffNano {
							delete(sh.buckets, k)
						}
					}
					sh.mu.Unlock()
				}
				for i := range g.rrlShards {
					sh := &g.rrlShards[i]
					sh.mu.Lock()
					for k, b := range sh.buckets {
						if b.windowAt < cutoffSec {
							delete(sh.buckets, k)
						}
					}
					sh.mu.Unlock()
				}
			}
		}
	}()
}

// CheckACL returns true if the client IP is permitted to query the server.
func (g *Guard) CheckACL(ip netip.Addr) bool {
	s := g.snap.Load()
	if s == nil || !ip.IsValid() {
		return true
	}
	for _, p := range s.denyCIDRs {
		if p.Contains(ip) {
			return false
		}
	}
	if len(s.allowCIDRs) == 0 {
		return true
	}
	for _, p := range s.allowCIDRs {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// AllowQuery applies per-client IP token-bucket rate limiting.
func (g *Guard) AllowQuery(ip netip.Addr) bool {
	s := g.snap.Load()
	if s == nil || s.rateLimitQPS <= 0 || !ip.IsValid() {
		return true
	}
	now := time.Now().UnixNano()
	sh := &g.rateShards[addrHash(ip)&(rateShards-1)]

	sh.mu.Lock()
	b, ok := sh.buckets[ip]
	if !ok {
		b = &tokenBucket{tokens: s.rateLimitBurst - 1, lastNano: now}
		sh.buckets[ip] = b
		sh.mu.Unlock()
		return true
	}
	elapsedSec := float64(now-b.lastNano) / 1e9
	if elapsedSec > 0 {
		b.tokens += elapsedSec * s.rateLimitQPS
		if b.tokens > s.rateLimitBurst {
			b.tokens = s.rateLimitBurst
		}
		b.lastNano = now
	}
	if b.tokens >= 1.0 {
		b.tokens -= 1.0
		sh.mu.Unlock()
		return true
	}
	sh.mu.Unlock()
	return false
}

// RRLAction indicates what to do with a UDP response under Response Rate Limiting.
type RRLAction uint8

const (
	RRLPass     RRLAction = iota
	RRLTruncate           // Slip: send truncated TC=1 response to force TCP
	RRLDrop               // Silently drop packet
)

// CheckRRL evaluates Response Rate Limiting for UDP responses to prevent DNS amplification.
func (g *Guard) CheckRRL(ip netip.Addr, qname string, rcode int) RRLAction {
	s := g.snap.Load()
	if s == nil || !s.rrlEnabled || s.rrlResponsesPerSec <= 0 || !ip.IsValid() {
		return RRLPass
	}
	var pfx netip.Prefix
	if ip.Is4() {
		pfx = netip.PrefixFrom(ip, 24).Masked()
	} else {
		pfx = netip.PrefixFrom(ip, 56).Masked()
	}
	key := rrlKey{prefix: pfx, qname: strings.ToLower(qname), rcode: rcode}
	nowSec := time.Now().Unix()
	sh := &g.rrlShards[addrHash(pfx.Addr())&(rateShards-1)]

	sh.mu.Lock()
	b, ok := sh.buckets[key]
	if !ok || b.windowAt != nowSec {
		sh.buckets[key] = &rrlBucket{count: 1, windowAt: nowSec}
		sh.mu.Unlock()
		return RRLPass
	}
	b.count++
	if b.count <= s.rrlResponsesPerSec {
		sh.mu.Unlock()
		return RRLPass
	}
	b.dropped++
	slip := s.rrlSlip
	dropped := b.dropped
	sh.mu.Unlock()

	if slip > 0 && dropped%slip == 0 {
		return RRLTruncate
	}
	return RRLDrop
}

// ShouldRefuseAnyUDP returns true if ANY queries over UDP should be refused to stop amplification.
func (g *Guard) ShouldRefuseAnyUDP(proto string, qtype uint16) bool {
	s := g.snap.Load()
	return s != nil && s.refuseAnyUDP && proto == "udp" && qtype == dns.TypeANY
}

// IsDNSRebinding checks whether an upstream response for a public domain contains private/local IPs.
func (g *Guard) IsDNSRebinding(qname string, resp *dns.Msg) bool {
	s := g.snap.Load()
	if s == nil || !s.dnsRebindingProtection || resp == nil {
		return false
	}
	clean := strings.TrimSuffix(strings.ToLower(qname), ".")
	if !strings.ContainsRune(clean, '.') {
		return false // single-label local hostname
	}
	for _, allow := range s.rebindingAllowDomains {
		if clean == allow || strings.HasSuffix(clean, "."+allow) {
			return false
		}
	}
	for _, rr := range resp.Answer {
		switch v := rr.(type) {
		case *dns.A:
			if addr, ok := netip.AddrFromSlice(v.A.To4()); ok && isPrivateOrLocal(addr) {
				return true
			}
		case *dns.AAAA:
			if addr, ok := netip.AddrFromSlice(v.AAAA.To16()); ok && isPrivateOrLocal(addr) {
				return true
			}
		}
	}
	return false
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

func isPrivateOrLocal(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsUnspecified() || cgnatPrefix.Contains(addr)
}

func parsePrefixes(cidrs []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		if p, err := netip.ParsePrefix(c); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func addrHash(ip netip.Addr) uint64 {
	b := ip.As16()
	var h uint64 = 14695981039346656037
	for _, v := range b {
		h ^= uint64(v)
		h *= 1099511628211
	}
	return h
}
