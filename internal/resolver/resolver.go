package resolver

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/config"
	"github.com/vortex-dns/vortex/internal/netutil"
	"golang.org/x/sync/singleflight"
)

// Result contains the resolved DNS message and upstream metadata.
type Result struct {
	Msg      *dns.Msg
	Upstream string
	RTT      time.Duration
}

// ResolveOptions configures per-query resolution behavior including optional per-client custom upstreams.
type ResolveOptions struct {
	ClientIP        netip.Addr
	ClientID        string
	CustomUpstreams []string // Optional per-client upstream overrides (supports [/domain/]addr syntax)
	CustomKey       string   // Deterministic isolation key for singleflight coalescing
	Prefetch        bool     // True for background cache prefetch (enables delegation reuse with grace window)
}

// RecursiveStats reports internal health and cache sizing for recursive resolution.
type RecursiveStats struct {
	NSCacheEntries     int    `json:"ns_cache_entries"`
	TrackedServers     int    `json:"tracked_servers"`
	ThrottledEntries   int    `json:"throttled_entries"`
	DNSKEYCacheEntries int    `json:"dnskey_cache_entries"`
	PrefetchReuses     uint64 `json:"prefetch_delegation_reuses"`
}

// Resolver performs recursive or forwarding DNS resolution with singleflight coalescing,
// fastest/parallel/failover upstream selection, EDNS0/ECS, 0x20 randomization,
// delegation/glue caching, decaying-EWMA NS speed ranking, granular throttling, and DNSSEC validation.
type Resolver struct {
	cfg          atomic.Pointer[config.ResolverConfig]
	upstreamPtr  atomic.Pointer[UpstreamSet]
	mu           sync.RWMutex
	upstreamSet  *UpstreamSet
	bootstrap    *BootstrapResolver
	outbound     *netutil.OutboundDialer
	clientMgr    *clientUpstreamManager
	rootHints    []string
	trustAnchors map[string][]*dns.DS
	nsCache        *NSCache
	speeds         *DecayingSpeedTable
	throttle       *ThrottleTable
	dnskeyCache    *dnskeyCache
	prefetchReuses atomic.Uint64
	rrIndex        atomic.Uint64
	sf           singleflight.Group
	logger       *slog.Logger
}

// New creates a Resolver from configuration.
func New(cfg config.ResolverConfig, logger *slog.Logger) (*Resolver, error) {
	if logger == nil {
		logger = slog.Default()
	}
	r := &Resolver{
		outbound:     netutil.NewOutboundDialer(netutil.IPv6Auto),
		clientMgr:    newClientUpstreamManager(),
		rootHints:    append([]string(nil), RootHints...),
		trustAnchors: defaultRootTrustAnchors(),
		nsCache:      NewNSCache(cfg.NSCacheMaxEntries),
		speeds:       NewDecayingSpeedTable(defaultSpeedDecaySec),
		throttle:     NewThrottleTable(cfg.ServerDownMaxFails, 30*time.Second),
		dnskeyCache:  newDNSKEYCache(),
		logger:       logger,
	}
	if err := r.UpdateConfig(cfg); err != nil {
		return nil, err
	}
	return r, nil
}

// SetRootHints overrides the root hints list (primarily for private roots or deterministic tests).
func (r *Resolver) SetRootHints(addrs []string) {
	r.mu.Lock()
	r.rootHints = append([]string(nil), addrs...)
	r.mu.Unlock()
	r.nsCache.Flush()
}

func (r *Resolver) getRootHints() []string {
	r.mu.RLock()
	out := append([]string(nil), r.rootHints...)
	r.mu.RUnlock()
	return out
}

// SetTrustAnchors overrides the DNSSEC trust anchors map (zone FQDN -> DS list) and clears cached keys.
func (r *Resolver) SetTrustAnchors(anchors map[string][]*dns.DS) {
	norm := make(map[string][]*dns.DS, len(anchors))
	for z, list := range anchors {
		norm[strings.ToLower(dns.Fqdn(z))] = append([]*dns.DS(nil), list...)
	}
	r.mu.Lock()
	r.trustAnchors = norm
	r.mu.Unlock()
	r.dnskeyCache.flush()
}

func (r *Resolver) getTrustAnchor(zone string) []*dns.DS {
	r.mu.RLock()
	list := r.trustAnchors[strings.ToLower(dns.Fqdn(zone))]
	r.mu.RUnlock()
	return list
}

func (r *Resolver) hasTrustAnchorFor(qname string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	cur := strings.ToLower(dns.Fqdn(qname))
	for {
		if len(r.trustAnchors[cur]) > 0 {
			return true
		}
		if cur == "." {
			return false
		}
		cur = parentZoneName(cur)
	}
}

// RecursiveStats returns current delegation cache, speed tracker, throttle, and DNSKEY cache metrics.
func (r *Resolver) RecursiveStats() RecursiveStats {
	return RecursiveStats{
		NSCacheEntries:     r.nsCache.Len(),
		TrackedServers:     r.speeds.Len(),
		ThrottledEntries:   r.throttle.ActiveCount(time.Now()),
		DNSKEYCacheEntries: r.dnskeyCache.len(),
		PrefetchReuses:     r.prefetchReuses.Load(),
	}
}

// FlushRecursiveCaches clears cached delegations, glue, and validated DNSKEYs.
func (r *Resolver) FlushRecursiveCaches() {
	r.nsCache.Flush()
	r.dnskeyCache.flush()
}

// InvalidateClientUpstreams drops lazily compiled per-client custom upstream sets.
func (r *Resolver) InvalidateClientUpstreams() {
	r.clientMgr.Invalidate()
}

// ClientUpstreamPoolCount returns the number of lazily materialized per-client upstream sets.
func (r *Resolver) ClientUpstreamPoolCount() int {
	return r.clientMgr.Len()
}

// BootstrapResolver returns the active dynamic bootstrap DNS resolver.
func (r *Resolver) BootstrapResolver() *BootstrapResolver {
	r.mu.RLock()
	b := r.bootstrap
	r.mu.RUnlock()
	return b
}

// OutboundDialer returns the shared Happy-Eyeballs outbound dialer used by Vortex.
func (r *Resolver) OutboundDialer() *netutil.OutboundDialer {
	r.mu.RLock()
	d := r.outbound
	r.mu.RUnlock()
	return d
}

// SetOutboundDialer attaches a shared OutboundDialer and wires its host lookup to BootstrapResolver.
func (r *Resolver) SetOutboundDialer(d *netutil.OutboundDialer) {
	if d == nil {
		return
	}
	r.mu.Lock()
	r.outbound = d
	boot := r.bootstrap
	r.mu.Unlock()
	if boot != nil {
		boot.SetOutboundDialer(d)
		d.SetLookupFunc(boot.LookupIP)
	}
}

// UpdateConfig hot-reloads resolver settings, bootstrap DNS, conditional/fallback upstreams,
// and invalidates lazy per-client upstream caches.
func (r *Resolver) UpdateConfig(cfg config.ResolverConfig) error {
	r.mu.RLock()
	outbound := r.outbound
	r.mu.RUnlock()
	if outbound == nil {
		outbound = netutil.NewOutboundDialer(netutil.IPv6Auto)
	}
	boot := NewBootstrapResolver(cfg.BootstrapDNS, cfg.Timeout.Duration)
	boot.SetOutboundDialer(outbound)
	outbound.SetLookupFunc(boot.LookupIP)
	set, err := buildUpstreamSet(
		cfg.Upstreams,
		cfg.FallbackUpstreams,
		cfg.ConditionalUpstreams,
		cfg.Timeout.Duration,
		boot,
	)
	if err != nil {
		return err
	}
	r.cfg.Store(&cfg)
	r.upstreamPtr.Store(set)
	r.mu.Lock()
	oldSet := r.upstreamSet
	r.outbound = outbound
	r.bootstrap = boot
	r.upstreamSet = set
	r.mu.Unlock()
	if oldSet != nil {
		// Defer closing old pooled connections slightly so any in-flight queries complete cleanly.
		go func(prev *UpstreamSet) {
			time.Sleep(5 * time.Second)
			for _, u := range prev.all {
				u.Close()
			}
		}(oldSet)
	}
	r.clientMgr.Invalidate()
	return nil
}

// UpstreamTestResult reports the outcome of testing a candidate upstream address before saving.
type UpstreamTestResult struct {
	OK         bool     `json:"ok"`
	Address    string   `json:"address"`
	Protocol   string   `json:"protocol"`
	LatencyMs  float64  `json:"latency_ms"`
	ResolvedIP string   `json:"resolved_ip,omitempty"`
	Domains    []string `json:"domains,omitempty"`
	Error      string   `json:"error,omitempty"`
}

// TestUpstream validates rawAddr and sends a real test DNS query (example.com A) with a 5s timeout.
func (r *Resolver) TestUpstream(ctx context.Context, rawAddr string) UpstreamTestResult {
	parsed, err := ParseUpstreamAddress(rawAddr)
	if err != nil {
		return UpstreamTestResult{OK: false, Address: rawAddr, Error: err.Error()}
	}
	if parsed.IsDefaultRef {
		return UpstreamTestResult{
			OK:       true,
			Address:  rawAddr,
			Protocol: "default",
			Domains:  parsed.Domains,
		}
	}

	testCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	boot := r.BootstrapResolver()
	up, err := NewUpstreamWithBootstrap(config.UpstreamConfig{
		Name:        "test",
		Address:     parsed.Address,
		BootstrapIP: parsed.BootstrapIP,
	}, 4*time.Second, boot)
	if err != nil {
		return UpstreamTestResult{OK: false, Address: rawAddr, Protocol: parsed.Protocol, Domains: parsed.Domains, Error: err.Error()}
	}
	defer up.Close()

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	q.RecursionDesired = true
	q.SetEdns0(1232, false)

	resp, rtt, err := up.Exchange(testCtx, q)
	if err != nil {
		return UpstreamTestResult{
			OK:        false,
			Address:   rawAddr,
			Protocol:  parsed.Protocol,
			LatencyMs: float64(rtt.Microseconds()) / 1000.0,
			Domains:   parsed.Domains,
			Error:     netutil.FriendlyError(err),
		}
	}
	if resp == nil || resp.Rcode == dns.RcodeServerFailure || resp.Rcode == dns.RcodeRefused {
		rc := "empty response"
		if resp != nil {
			rc = "upstream returned " + dns.RcodeToString[resp.Rcode]
		}
		return UpstreamTestResult{
			OK:        false,
			Address:   rawAddr,
			Protocol:  parsed.Protocol,
			LatencyMs: float64(rtt.Microseconds()) / 1000.0,
			Domains:   parsed.Domains,
			Error:     rc,
		}
	}
	resolvedIP := ""
	for _, rr := range resp.Answer {
		if a, ok := rr.(*dns.A); ok {
			resolvedIP = a.A.String()
			break
		}
	}
	return UpstreamTestResult{
		OK:         true,
		Address:    rawAddr,
		Protocol:   parsed.Protocol,
		LatencyMs:  float64(rtt.Microseconds()) / 1000.0,
		ResolvedIP: resolvedIP,
		Domains:    parsed.Domains,
	}
}

// ProbeAllNow runs a one-shot concurrent health check across all configured upstreams (bounded 3s timeout).
func (r *Resolver) ProbeAllNow(ctx context.Context) {
	set := r.upstreamPtr.Load()
	if set == nil {
		return
	}
	var wg sync.WaitGroup
	for _, u := range set.all {
		wg.Add(1)
		go func(up *Upstream) {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			up.HealthCheck(cctx)
		}(u)
	}
	wg.Wait()
}

// StartHealthChecks runs periodic upstream probes in the background.
func (r *Resolver) StartHealthChecks(ctx context.Context) {
	go func() {
		for {
			interval := r.cfg.Load().HealthCheckInterval.Duration
			if interval <= 0 {
				interval = 30 * time.Second
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(interval):
				r.mu.RLock()
				var ups []*Upstream
				if r.upstreamSet != nil {
					ups = append([]*Upstream(nil), r.upstreamSet.all...)
				}
				r.mu.RUnlock()
				for _, u := range ups {
					checkCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
					u.HealthCheck(checkCtx)
					cancel()
				}
			}
		}
	}()
}

// UpstreamStats returns health and latency metrics for all configured upstreams.
func (r *Resolver) UpstreamStats() []UpstreamStats {
	r.mu.RLock()
	var ups []*Upstream
	if r.upstreamSet != nil {
		ups = append([]*Upstream(nil), r.upstreamSet.all...)
	}
	r.mu.RUnlock()
	out := make([]UpstreamStats, len(ups))
	for i, u := range ups {
		out[i] = u.Stats()
	}
	return out
}

// Resolve handles a DNS query with singleflight deduplication across identical in-flight queries.
func (r *Resolver) Resolve(ctx context.Context, req *dns.Msg, clientIP netip.Addr) (*Result, error) {
	return r.ResolveWithOptions(ctx, req, ResolveOptions{ClientIP: clientIP})
}

// ResolveWithOptions handles a DNS query with optional per-client custom upstreams and singleflight isolation.
func (r *Resolver) ResolveWithOptions(ctx context.Context, req *dns.Msg, opts ResolveOptions) (*Result, error) {
	if req == nil || len(req.Question) == 0 {
		return nil, errors.New("empty DNS request")
	}
	cfg := r.cfg.Load()
	q := req.Question[0]
	origQName := q.Name
	wantDO := cfg.DNSSECValidate
	if opt := req.IsEdns0(); opt != nil && opt.Do() {
		wantDO = true
	}

	// Coalesce identical concurrent upstream queries via singleflight.
	// Per-client custom upstreams include their isolation key so different upstream views never coalesce.
	sfKey := fmt.Sprintf("%s|%d|%d|%v|%v", strings.ToLower(origQName), q.Qtype, q.Qclass, wantDO, req.CheckingDisabled)
	if opts.CustomKey != "" {
		sfKey += "|cu=" + opts.CustomKey
	} else if len(opts.CustomUpstreams) > 0 {
		sfKey += "|cu=" + canonicalUpstreamsKey(opts.CustomUpstreams)
	}
	if cfg.ECSEnabled && opts.ClientIP.IsValid() {
		sfKey += "|" + maskClientPrefix(opts.ClientIP, cfg.ECSIPv4Prefix, cfg.ECSIPv6Prefix).String()
	}

	val, err, _ := r.sf.Do(sfKey, func() (any, error) {
		return r.resolveUncoalesced(ctx, req, opts, wantDO)
	})
	if err != nil {
		return nil, err
	}
	shared := val.(*Result)
	// Return an independent copy with the caller's exact transaction ID and original QNAME casing
	// across Question, Answer, Authority, and Additional owner names.
	cp := shared.Msg.Copy()
	cp.Id = req.Id
	RestoreQNameCase(cp, origQName)
	return &Result{
		Msg:      cp,
		Upstream: shared.Upstream,
		RTT:      shared.RTT,
	}, nil
}

// RestoreQNameCase rewrites Question[0].Name and every Answer, Authority, and Additional
// RR owner name that equals targetQName case-insensitively to targetQName's exact casing.
// For CNAME chains, the first link matches targetQName and receives the exact client casing,
// while subsequent target owner names remain untouched.
func RestoreQNameCase(msg *dns.Msg, targetQName string) {
	if msg == nil || targetQName == "" {
		return
	}
	if len(msg.Question) > 0 && strings.EqualFold(msg.Question[0].Name, targetQName) {
		msg.Question[0].Name = targetQName
	}
	for _, rr := range msg.Answer {
		if rr != nil && strings.EqualFold(rr.Header().Name, targetQName) {
			rr.Header().Name = targetQName
		}
	}
	for _, rr := range msg.Ns {
		if rr != nil && strings.EqualFold(rr.Header().Name, targetQName) {
			rr.Header().Name = targetQName
		}
	}
	for _, rr := range msg.Extra {
		if rr != nil && rr.Header().Rrtype != dns.TypeOPT && strings.EqualFold(rr.Header().Name, targetQName) {
			rr.Header().Name = targetQName
		}
	}
}

func (r *Resolver) resolveUncoalesced(ctx context.Context, req *dns.Msg, opts ResolveOptions, wantDO bool) (*Result, error) {
	cfg := r.cfg.Load()
	start := time.Now()
	q := req.Question[0]
	canonicalLower := strings.ToLower(q.Name)

	// Send canonical lowercase internally; 0x20 randomization is applied per-upstream in
	// ExchangeWith0x20 so non-echoing upstreams can be remembered independently for 1 hour.
	outReq := new(dns.Msg)
	outReq.SetQuestion(canonicalLower, q.Qtype)
	outReq.Question[0].Qclass = q.Qclass
	outReq.RecursionDesired = true
	outReq.CheckingDisabled = req.CheckingDisabled

	// Attach EDNS0 (and optional EDNS Client Subnet).
	udpSize := cfg.EDNS0UDPSize
	if udpSize < 512 {
		udpSize = 1232
	}
	outReq.SetEdns0(udpSize, wantDO)
	if cfg.ECSEnabled && opts.ClientIP.IsValid() {
		attachECS(outReq, opts.ClientIP, cfg.ECSIPv4Prefix, cfg.ECSIPv6Prefix)
	}

	globalSet := r.upstreamPtr.Load()
	boot := r.BootstrapResolver()

	var (
		resp      *dns.Msg
		upName    string
		err       error
		handled   bool
		clientSet *UpstreamSet
	)

	// 1. Lazily compile per-client custom upstreams if configured for this client.
	if len(opts.CustomUpstreams) > 0 {
		clientSet, err = r.clientMgr.GetOrCompile(opts.CustomUpstreams, cfg.Timeout.Duration, boot)
		if err != nil {
			r.logger.Warn("invalid client custom_upstreams; falling back to global upstreams",
				"client_ip", opts.ClientIP.String(), "client_id", opts.ClientID, "err", err)
			err = nil
		}
	}

	// 2. Per-client conditional domain match (highest priority).
	if clientSet != nil && !clientSet.conditional.isEmpty() {
		if route, _, ok := clientSet.conditional.Match(q.Name); ok && !route.useDefault {
			resp, upName, err = r.forwardConditional(ctx, outReq, route)
			if err == nil || !route.fallback {
				handled = true
			}
		}
	}

	// 3. Per-client default upstreams (override global upstreams for this client).
	if !handled && clientSet != nil && len(clientSet.defaults) > 0 {
		resp, upName, err = r.forwardWithStrategy(ctx, outReq, clientSet.defaults)
		handled = true
	}

	// 4. Global conditional domain routes (active in both forward and recursive modes).
	// A "[/example.com/]#" rule sets route.useDefault=true to route back to the default upstreams.
	if !handled && globalSet != nil && !globalSet.conditional.isEmpty() {
		if route, _, ok := globalSet.conditional.Match(q.Name); ok && !route.useDefault {
			resp, upName, err = r.forwardConditional(ctx, outReq, route)
			if err == nil || !route.fallback {
				handled = true
			}
		}
	}

	// 5. Global resolver mode (recursive or forward) + automatic fallback upstreams on failure.
	if !handled {
		if cfg.Mode == "recursive" {
			resp, err = r.resolveRecursiveWithOptions(ctx, outReq, opts.Prefetch)
			upName = "recursive:root"
		} else if globalSet != nil {
			resp, upName, err = r.forwardWithStrategy(ctx, outReq, globalSet.defaults)
		} else {
			err = errors.New("no upstreams configured")
		}

		if (err != nil || resp == nil || resp.Rcode == dns.RcodeServerFailure) && globalSet != nil && len(globalSet.fallbacks) > 0 {
			fbResp, fbName, fbErr := r.forwardWithStrategy(ctx, outReq, globalSet.fallbacks)
			if fbErr == nil && fbResp != nil {
				resp, upName, err = fbResp, "fallback:"+fbName, nil
			}
		}
	}

	if err != nil {
		return nil, err
	}

	// Verify question name matches case-insensitively and canonicalize owner names to lowercase
	// so neither singleflight nor caches ever retain randomized 0x20 upstream casing.
	if len(resp.Question) > 0 && !strings.EqualFold(resp.Question[0].Name, canonicalLower) {
		return nil, errors.New("upstream question name mismatch")
	}
	RestoreQNameCase(resp, canonicalLower)

	// DNSSEC validation
	if cfg.DNSSECValidate && !req.CheckingDisabled {
		if !r.ValidateDNSSEC(ctx, req, resp) {
			bogus := new(dns.Msg)
			bogus.SetRcode(req, dns.RcodeServerFailure)
			AttachEDE(req, bogus, dns.ExtendedErrorCodeDNSBogus, "DNSSEC validation failed")
			return &Result{Msg: bogus, Upstream: upName, RTT: time.Since(start)}, nil
		}
	}

	resp.RecursionAvailable = true
	return &Result{
		Msg:      resp,
		Upstream: upName,
		RTT:      time.Since(start),
	}, nil
}

// forwardConditional evaluates priority tiers in ascending order; equal-priority servers race concurrently.
func (r *Resolver) forwardConditional(ctx context.Context, req *dns.Msg, route *conditionalRoute) (*dns.Msg, string, error) {
	var lastErr error
	for _, tier := range route.tiers {
		if len(tier.upstreams) == 0 {
			continue
		}
		var (
			resp *dns.Msg
			name string
			err  error
		)
		if len(tier.upstreams) == 1 {
			resp, name, err = r.forwardSequential(ctx, req, tier.upstreams)
		} else {
			resp, name, err = r.forwardParallel(ctx, req, tier.upstreams)
		}
		if err == nil && resp != nil && resp.Rcode != dns.RcodeServerFailure {
			return resp, name, nil
		}
		if err != nil {
			lastErr = err
		} else if resp != nil {
			lastErr = fmt.Errorf("conditional upstream %s returned SERVFAIL", name)
		}
	}
	if lastErr == nil {
		lastErr = errors.New("all conditional upstreams failed")
	}
	return nil, "", lastErr
}

func (r *Resolver) forwardQuery(ctx context.Context, req *dns.Msg) (*dns.Msg, string, error) {
	r.mu.RLock()
	globalSet := r.upstreamSet
	r.mu.RUnlock()
	if globalSet == nil {
		return nil, "", errors.New("no upstreams configured")
	}
	if len(req.Question) > 0 && !globalSet.conditional.isEmpty() {
		if route, _, ok := globalSet.conditional.Match(req.Question[0].Name); ok {
			resp, name, err := r.forwardConditional(ctx, req, route)
			if err == nil || !route.fallback {
				return resp, name, err
			}
		}
	}
	resp, name, err := r.forwardWithStrategy(ctx, req, globalSet.defaults)
	if (err != nil || resp == nil || resp.Rcode == dns.RcodeServerFailure) && len(globalSet.fallbacks) > 0 {
		fbResp, fbName, fbErr := r.forwardWithStrategy(ctx, req, globalSet.fallbacks)
		if fbErr == nil && fbResp != nil {
			return fbResp, "fallback:" + fbName, nil
		}
	}
	return resp, name, err
}

func (r *Resolver) forwardWithStrategy(ctx context.Context, req *dns.Msg, ups []*Upstream) (*dns.Msg, string, error) {
	if len(ups) == 0 {
		return nil, "", errors.New("no upstreams configured")
	}

	// Prefer healthy upstreams; fall back to all if every upstream is marked degraded.
	candidates := make([]*Upstream, 0, len(ups))
	for _, u := range ups {
		if u.healthy.Load() {
			candidates = append(candidates, u)
		}
	}
	if len(candidates) == 0 {
		candidates = ups
	}

	strategy := r.cfg.Load().Strategy
	switch strategy {
	case "parallel":
		return r.forwardParallel(ctx, req, candidates)
	case "round_robin":
		start := int(r.rrIndex.Add(1)-1) % len(candidates)
		ordered := make([]*Upstream, len(candidates))
		for i := range candidates {
			ordered[i] = candidates[(start+i)%len(candidates)]
		}
		return r.forwardSequential(ctx, req, ordered)
	case "failover":
		return r.forwardSequential(ctx, req, candidates)
	default: // "fastest"
		sort.Slice(candidates, func(i, j int) bool {
			return candidates[i].ewmaMicros.Load() < candidates[j].ewmaMicros.Load()
		})
		return r.forwardSequential(ctx, req, candidates)
	}
}

func (r *Resolver) forwardSequential(ctx context.Context, req *dns.Msg, ups []*Upstream) (*dns.Msg, string, error) {
	var lastErr error
	isSole := len(ups) == 1
	qname := ""
	var qtype uint16
	if len(req.Question) > 0 {
		qname = req.Question[0].Name
		qtype = req.Question[0].Qtype
	}
	use0x20 := r.cfg.Load().Use0x20
	for _, u := range ups {
		resp, _, err := u.ExchangeWith0x20(ctx, req, use0x20)
		if err == nil && resp != nil {
			if resp.Rcode == dns.RcodeServerFailure {
				r.throttle.RecordFailure(u.dialAddr, qname, qtype, ThrottleServFail, false, isSole, time.Now())
				if !isSole {
					lastErr = fmt.Errorf("upstream %s returned SERVFAIL", u.name)
					continue
				}
			}
			r.throttle.ClearIP(u.dialAddr)
			if resp.Rcode != dns.RcodeServerFailure {
				u.RecordWin()
			}
			return resp, u.name, nil
		}
		r.throttle.RecordFailure(u.dialAddr, qname, qtype, ThrottleTimeout, false, isSole, time.Now())
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("all upstreams failed")
	}
	return nil, "", lastErr
}

func (r *Resolver) forwardParallel(ctx context.Context, req *dns.Msg, ups []*Upstream) (*dns.Msg, string, error) {
	type outcome struct {
		up   *Upstream
		resp *dns.Msg
		name string
		err  error
	}
	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	use0x20 := r.cfg.Load().Use0x20
	ch := make(chan outcome, len(ups))
	for _, u := range ups {
		up := u
		qCopy := req.Copy()
		go func() {
			resp, _, err := up.ExchangeWith0x20(raceCtx, qCopy, use0x20)
			ch <- outcome{up: up, resp: resp, name: up.name, err: err}
		}()
	}

	var lastErr error
	for i := 0; i < len(ups); i++ {
		select {
		case <-ctx.Done():
			return nil, "", ctx.Err()
		case res := <-ch:
			if res.err == nil && res.resp != nil && res.resp.Rcode != dns.RcodeServerFailure {
				res.up.RecordWin()
				return res.resp, res.name, nil
			}
			if res.err != nil {
				lastErr = res.err
			} else if res.resp != nil {
				lastErr = fmt.Errorf("upstream %s returned rcode %d", res.name, res.resp.Rcode)
			}
		}
	}
	if lastErr == nil {
		lastErr = errors.New("all parallel upstreams failed")
	}
	return nil, "", lastErr
}

// randomize0x20 toggles ASCII letter case randomly (draft-vixie-dnsext-dns0x20).
func randomize0x20(name string) string {
	b := []byte(name)
	rnd := make([]byte, (len(b)+7)/8)
	_, _ = rand.Read(rnd)
	for i, c := range b {
		bit := (rnd[i/8] >> (uint(i) % 8)) & 1
		if c >= 'a' && c <= 'z' {
			if bit == 1 {
				b[i] = c - ('a' - 'A')
			}
		} else if c >= 'A' && c <= 'Z' {
			if bit == 0 {
				b[i] = c + ('a' - 'A')
			}
		}
	}
	return string(b)
}

func maskClientPrefix(ip netip.Addr, v4Bits, v6Bits uint8) netip.Prefix {
	ip = ip.Unmap()
	if ip.Is4() {
		if v4Bits == 0 || v4Bits > 32 {
			v4Bits = 24
		}
		return netip.PrefixFrom(ip, int(v4Bits)).Masked()
	}
	if v6Bits == 0 || v6Bits > 128 {
		v6Bits = 56
	}
	return netip.PrefixFrom(ip, int(v6Bits)).Masked()
}

func attachECS(msg *dns.Msg, clientIP netip.Addr, v4Bits, v6Bits uint8) {
	opt := msg.IsEdns0()
	if opt == nil {
		return
	}
	pfx := maskClientPrefix(clientIP, v4Bits, v6Bits)
	addr := pfx.Addr()
	ecs := &dns.EDNS0_SUBNET{
		Code:          dns.EDNS0SUBNET,
		SourceNetmask: uint8(pfx.Bits()),
		SourceScope:   0,
	}
	if addr.Is4() {
		ecs.Family = 1
		a4 := addr.As4()
		ecs.Address = net.IP(a4[:])
	} else {
		ecs.Family = 2
		a16 := addr.As16()
		ecs.Address = net.IP(a16[:])
	}
	opt.Option = append(opt.Option, ecs)
}
