package resolver

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/netutil"
)

const (
	bootstrapMinTTL = 30 * time.Second
	bootstrapMaxTTL = 1 * time.Hour
)

type bootstrapCacheEntry struct {
	addrs     []netip.Addr
	expiresAt time.Time
}

// BootstrapResolver resolves hostnames of encrypted or named upstream servers
// (DoH, DoT, DoQ, UDP/TCP) without using the system resolver (avoiding self-loops
// when Vortex itself is configured as the host DNS server).
//
// Resolution order:
//  1. Literal IP address (zero network calls)
//  2. Local hosts table (/etc/hosts or Windows hosts file)
//  3. In-memory TTL cache
//  4. Parallel race across configured IP-literal bootstrap DNS servers
type BootstrapResolver struct {
	servers  []string
	timeout  time.Duration
	client   *dns.Client
	outbound *netutil.OutboundDialer

	mu       sync.RWMutex
	cache    map[string]bootstrapCacheEntry
	hosts    map[string][]netip.Addr
	hostsMod time.Time
	hostsRef string
}

// SetOutboundDialer attaches the shared OutboundDialer so bootstrap lookups respect
// network.ipv6 policy and share IPv6 reachability cooldown state.
func (b *BootstrapResolver) SetOutboundDialer(d *netutil.OutboundDialer) {
	b.mu.Lock()
	b.outbound = d
	b.mu.Unlock()
}

func (b *BootstrapResolver) getOutbound() *netutil.OutboundDialer {
	b.mu.RLock()
	d := b.outbound
	b.mu.RUnlock()
	return d
}

// NewBootstrapResolver creates a caching parallel bootstrap resolver from IP or IP:port strings.
func NewBootstrapResolver(servers []string, timeout time.Duration) *BootstrapResolver {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	normalized := make([]string, 0, len(servers))
	for _, raw := range servers {
		if addr, ok := normalizeBootstrapServer(raw); ok {
			normalized = append(normalized, addr)
		}
	}
	br := &BootstrapResolver{
		servers:  normalized,
		timeout:  timeout,
		client:   &dns.Client{Net: "udp", Timeout: timeout, UDPSize: 1232},
		cache:    make(map[string]bootstrapCacheEntry, 32),
		hosts:    make(map[string][]netip.Addr),
		hostsRef: defaultHostsFilePath(),
	}
	br.loadHostsFile()
	return br
}

// SetStaticHosts injects deterministic host -> IP mappings (useful for tests or static overrides).
func (b *BootstrapResolver) SetStaticHosts(entries map[string][]netip.Addr) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.hostsRef = "" // disable OS hosts reload once explicitly overridden
	b.hosts = make(map[string][]netip.Addr, len(entries))
	for k, v := range entries {
		norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(k)), ".")
		if norm != "" && len(v) > 0 {
			b.hosts[norm] = append([]netip.Addr(nil), v...)
		}
	}
}

// LookupIP resolves host to one or more IP addresses using hosts -> cache -> parallel bootstrap DNS.
func (b *BootstrapResolver) LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	clean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if clean == "" {
		return nil, errors.New("empty bootstrap host")
	}

	// 1. Literal IP fast path.
	if ip, err := netip.ParseAddr(clean); err == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}

	// 2. Local hosts file check.
	if ips := b.lookupHosts(clean); len(ips) > 0 {
		return ips, nil
	}

	// 3. TTL cache lookup.
	now := time.Now()
	b.mu.RLock()
	if entry, ok := b.cache[clean]; ok && now.Before(entry.expiresAt) && len(entry.addrs) > 0 {
		out := append([]netip.Addr(nil), entry.addrs...)
		b.mu.RUnlock()
		if d := b.getOutbound(); d != nil {
			if ordered := d.FilterAndOrderAddrs(out); len(ordered) > 0 {
				return ordered, nil
			}
		}
		return out, nil
	}
	b.mu.RUnlock()

	// 4. Parallel query across configured IP-literal bootstrap servers.
	if len(b.servers) == 0 {
		netKind := "ip"
		if d := b.getOutbound(); d != nil && d.IPv6Mode() == netutil.IPv6Disable {
			netKind = "ip4"
		}
		addrs, err := net.DefaultResolver.LookupNetIP(ctx, netKind, clean)
		if err != nil {
			return nil, fmt.Errorf("bootstrap system lookup %q: %w", clean, err)
		}
		if len(addrs) == 0 {
			return nil, fmt.Errorf("bootstrap system lookup %q: no addresses", clean)
		}
		b.storeCache(clean, addrs, 5*time.Minute)
		if d := b.getOutbound(); d != nil {
			if ordered := d.FilterAndOrderAddrs(addrs); len(ordered) > 0 {
				return ordered, nil
			}
		}
		return addrs, nil
	}

	addrs, ttl, err := b.queryParallel(ctx, clean)
	if err != nil {
		// Serve stale bootstrap IP if available when bootstrap DNS is transiently unreachable.
		b.mu.RLock()
		if entry, ok := b.cache[clean]; ok && len(entry.addrs) > 0 {
			out := append([]netip.Addr(nil), entry.addrs...)
			b.mu.RUnlock()
			if d := b.getOutbound(); d != nil {
				if ordered := d.FilterAndOrderAddrs(out); len(ordered) > 0 {
					return ordered, nil
				}
			}
			return out, nil
		}
		b.mu.RUnlock()
		return nil, err
	}

	b.storeCache(clean, addrs, ttl)
	if d := b.getOutbound(); d != nil {
		if ordered := d.FilterAndOrderAddrs(addrs); len(ordered) > 0 {
			return ordered, nil
		}
	}
	return addrs, nil
}

// Invalidate removes a cached hostname entry so the next dial re-bootstraps.
func (b *BootstrapResolver) Invalidate(host string) {
	clean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	b.mu.Lock()
	delete(b.cache, clean)
	b.mu.Unlock()
}

func (b *BootstrapResolver) storeCache(host string, addrs []netip.Addr, ttl time.Duration) {
	if ttl < bootstrapMinTTL {
		ttl = bootstrapMinTTL
	}
	if ttl > bootstrapMaxTTL {
		ttl = bootstrapMaxTTL
	}
	b.mu.Lock()
	b.cache[host] = bootstrapCacheEntry{
		addrs:     append([]netip.Addr(nil), addrs...),
		expiresAt: time.Now().Add(ttl),
	}
	b.mu.Unlock()
}

func (b *BootstrapResolver) queryParallel(ctx context.Context, host string) ([]netip.Addr, time.Duration, error) {
	type res struct {
		qtype uint16
		addrs []netip.Addr
		ttl   time.Duration
		err   error
	}

	qCtx, cancel := context.WithTimeout(ctx, b.timeout)
	defer cancel()

	// Collect BOTH A and AAAA answers so a faster AAAA reply never drops IPv4 records on IPv4-only hosts.
	qtypes := []uint16{dns.TypeA, dns.TypeAAAA}
	if d := b.getOutbound(); d != nil && d.IPv6Mode() == netutil.IPv6Disable {
		qtypes = []uint16{dns.TypeA}
	}
	total := len(b.servers) * len(qtypes)
	ch := make(chan res, total)

	fqdn := dns.Fqdn(host)
	for _, srv := range b.servers {
		for _, qt := range qtypes {
			serverAddr := srv
			qtype := qt
			go func() {
				req := new(dns.Msg)
				req.SetQuestion(fqdn, qtype)
				req.RecursionDesired = true
				resp, _, err := b.client.ExchangeContext(qCtx, req, serverAddr)
				if err != nil {
					ch <- res{qtype: qtype, err: err}
					return
				}
				if resp == nil || resp.Rcode != dns.RcodeSuccess {
					rc := -1
					if resp != nil {
						rc = resp.Rcode
					}
					ch <- res{qtype: qtype, err: fmt.Errorf("bootstrap %s rcode %d", serverAddr, rc)}
					return
				}
				addrs, minTTL := extractIPAnswers(resp)
				if len(addrs) == 0 {
					ch <- res{qtype: qtype, err: errors.New("no address records")}
					return
				}
				ch <- res{qtype: qtype, addrs: addrs, ttl: minTTL}
			}()
		}
	}

	var (
		v4Addrs  []netip.Addr
		v6Addrs  []netip.Addr
		minTTL   time.Duration
		lastErr  error
		grace    *time.Timer
		graceCh  <-chan time.Time
	)
	stopGrace := func() {
		if grace != nil {
			grace.Stop()
		}
	}
	defer stopGrace()

	wantV6 := len(qtypes) > 1
	for i := 0; i < total; i++ {
		select {
		case <-qCtx.Done():
			if len(v4Addrs) > 0 || len(v6Addrs) > 0 {
				return mergeBootstrapAddrs(v4Addrs, v6Addrs), minTTL, nil
			}
			if lastErr != nil {
				return nil, 0, fmt.Errorf("bootstrap lookup %q: %w", host, lastErr)
			}
			return nil, 0, fmt.Errorf("bootstrap lookup %q: %w", host, qCtx.Err())
		case <-graceCh:
			if len(v4Addrs) > 0 || len(v6Addrs) > 0 {
				return mergeBootstrapAddrs(v4Addrs, v6Addrs), minTTL, nil
			}
		case r := <-ch:
			if r.err == nil && len(r.addrs) > 0 {
				for _, a := range r.addrs {
					u := a.Unmap()
					if u.Is4() {
						v4Addrs = append(v4Addrs, u)
					} else {
						v6Addrs = append(v6Addrs, u)
					}
				}
				if minTTL == 0 || (r.ttl > 0 && r.ttl < minTTL) {
					minTTL = r.ttl
				}
				if !wantV6 && len(v4Addrs) > 0 {
					return mergeBootstrapAddrs(v4Addrs, nil), minTTL, nil
				}
				if len(v4Addrs) > 0 && len(v6Addrs) > 0 {
					return mergeBootstrapAddrs(v4Addrs, v6Addrs), minTTL, nil
				}
				// Wait briefly (150ms) for the complementary address family to arrive.
				if grace == nil {
					grace = time.NewTimer(150 * time.Millisecond)
					graceCh = grace.C
				}
			} else if r.err != nil {
				lastErr = r.err
			}
		}
	}
	if len(v4Addrs) > 0 || len(v6Addrs) > 0 {
		return mergeBootstrapAddrs(v4Addrs, v6Addrs), minTTL, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no bootstrap servers returned an address")
	}
	return nil, 0, fmt.Errorf("bootstrap lookup %q: %w", host, lastErr)
}

func mergeBootstrapAddrs(v4, v6 []netip.Addr) []netip.Addr {
	seen := make(map[netip.Addr]struct{}, len(v4)+len(v6))
	out := make([]netip.Addr, 0, len(v4)+len(v6))
	for _, a := range v4 {
		if _, dup := seen[a]; !dup {
			seen[a] = struct{}{}
			out = append(out, a)
		}
	}
	for _, a := range v6 {
		if _, dup := seen[a]; !dup {
			seen[a] = struct{}{}
			out = append(out, a)
		}
	}
	return out
}

func extractIPAnswers(resp *dns.Msg) ([]netip.Addr, time.Duration) {
	var addrs []netip.Addr
	var minTTL uint32 = 300
	first := true
	for _, rr := range resp.Answer {
		switch v := rr.(type) {
		case *dns.A:
			if a, ok := netip.AddrFromSlice(v.A); ok {
				addrs = append(addrs, a.Unmap())
				if first || v.Hdr.Ttl < minTTL {
					minTTL = v.Hdr.Ttl
					first = false
				}
			}
		case *dns.AAAA:
			if a, ok := netip.AddrFromSlice(v.AAAA); ok {
				addrs = append(addrs, a.Unmap())
				if first || v.Hdr.Ttl < minTTL {
					minTTL = v.Hdr.Ttl
					first = false
				}
			}
		}
	}
	return addrs, time.Duration(minTTL) * time.Second
}

func (b *BootstrapResolver) lookupHosts(host string) []netip.Addr {
	b.mu.RLock()
	path := b.hostsRef
	mod := b.hostsMod
	b.mu.RUnlock()

	if path != "" {
		if info, err := os.Stat(path); err == nil && info.ModTime().After(mod) {
			b.loadHostsFile()
		}
	}

	b.mu.RLock()
	ips := b.hosts[host]
	if len(ips) == 0 {
		b.mu.RUnlock()
		return nil
	}
	out := append([]netip.Addr(nil), ips...)
	b.mu.RUnlock()
	return out
}

func (b *BootstrapResolver) loadHostsFile() {
	b.mu.RLock()
	path := b.hostsRef
	b.mu.RUnlock()
	if path == "" {
		return
	}
	info, err := os.Stat(path)
	if err != nil {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()

	parsed := make(map[string][]netip.Addr)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ip, err := netip.ParseAddr(fields[0])
		if err != nil {
			continue
		}
		ip = ip.Unmap()
		for _, name := range fields[1:] {
			norm := strings.TrimSuffix(strings.ToLower(name), ".")
			if norm != "" {
				parsed[norm] = append(parsed[norm], ip)
			}
		}
	}

	b.mu.Lock()
	b.hosts = parsed
	b.hostsMod = info.ModTime()
	b.mu.Unlock()
}

func defaultHostsFilePath() string {
	if runtime.GOOS == "windows" {
		root := os.Getenv("SystemRoot")
		if root == "" {
			root = `C:\Windows`
		}
		return filepath.Join(root, "System32", "drivers", "etc", "hosts")
	}
	return "/etc/hosts"
}

func normalizeBootstrapServer(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	// Strip optional udp:// prefix.
	s = strings.TrimPrefix(s, "udp://")
	if ip, err := netip.ParseAddr(s); err == nil {
		return net.JoinHostPort(ip.Unmap().String(), "53"), true
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return "", false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return "", false
	}
	if port == "" {
		port = "53"
	}
	return net.JoinHostPort(ip.Unmap().String(), port), true
}
