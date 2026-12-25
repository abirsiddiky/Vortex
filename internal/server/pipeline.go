package server

import (
	"context"
	"encoding/binary"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/authority"
	"github.com/vortex-dns/vortex/internal/cache"
	"github.com/vortex-dns/vortex/internal/filter"
	"github.com/vortex-dns/vortex/internal/netutil"
	"github.com/vortex-dns/vortex/internal/resolver"
	"github.com/vortex-dns/vortex/internal/security"
	"github.com/vortex-dns/vortex/internal/stats"
)

// Pooled DNS messages and wire buffers to keep hot-path heap allocations near zero.
var (
	msgPool = sync.Pool{
		New: func() any { return new(dns.Msg) },
	}
	bufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 4096)
			return &b
		},
	}
)

// Pipeline executes the strict DNS query processing order:
// ACL -> rate limit -> filter -> authoritative zones -> cache -> resolver
type Pipeline struct {
	Guard     *security.Guard
	Filter    *filter.Engine
	Authority *authority.Engine
	Cache     *cache.Cache
	Resolver  *resolver.Resolver
	Stats     *stats.Collector

	cacheEnabled      bool
	inflightSem       chan struct{}
	overloadShedCount atomic.Uint64
	ipStrCache        sync.Map // caches clientIP -> string to avoid per-query IP formatting allocs

	logger     *slog.Logger
	outbound   *netutil.OutboundDialer
	aaaaPolicy atomic.Value // string: "pass", "filter-when-ipv6-down", "always-filter"

	// Rate-limited INFO logging for failed queries (max 10 lines/sec).
	failLogSec     atomic.Int64
	failLogCount   atomic.Uint32
	failLogDropped atomic.Uint64
}

// NewPipeline constructs a DNS query pipeline with bounded concurrency.
func NewPipeline(
	guard *security.Guard,
	flt *filter.Engine,
	auth *authority.Engine,
	c *cache.Cache,
	res *resolver.Resolver,
	st *stats.Collector,
	cacheEnabled bool,
	maxInflight int,
) *Pipeline {
	if maxInflight <= 0 {
		maxInflight = 65536
	}
	p := &Pipeline{
		Guard:        guard,
		Filter:       flt,
		Authority:    auth,
		Cache:        c,
		Resolver:     res,
		Stats:        st,
		cacheEnabled: cacheEnabled,
		inflightSem:  make(chan struct{}, maxInflight),
		logger:       slog.Default(),
	}
	p.aaaaPolicy.Store("pass")
	return p
}

// SetLogger configures the structured logger used for rate-limited failed-query visibility.
func (p *Pipeline) SetLogger(l *slog.Logger) {
	if l != nil {
		p.logger = l
	}
}

// SetOutboundDialer wires the shared OutboundDialer so "filter-when-ipv6-down" can inspect IPv6 reachability.
func (p *Pipeline) SetOutboundDialer(d *netutil.OutboundDialer) {
	p.outbound = d
}

// SetAAAAPolicy updates the global AAAA filtering policy live ("pass", "filter-when-ipv6-down", "always-filter").
func (p *Pipeline) SetAAAAPolicy(policy string) {
	switch strings.ToLower(strings.TrimSpace(policy)) {
	case "filter-when-ipv6-down", "always-filter":
		p.aaaaPolicy.Store(strings.ToLower(strings.TrimSpace(policy)))
	default:
		p.aaaaPolicy.Store("pass")
	}
}

// AAAAPolicy returns the active global AAAA filtering policy.
func (p *Pipeline) AAAAPolicy() string {
	if v, ok := p.aaaaPolicy.Load().(string); ok && v != "" {
		return v
	}
	return "pass"
}

func (p *Pipeline) shouldFilterAAAA(clientIP netip.Addr, clientID string) bool {
	eff := p.AAAAPolicy()
	if p.Filter != nil {
		if ov := p.Filter.ClientAAAAPolicy(clientIP, clientID); ov != "" {
			eff = ov
		}
	}
	switch eff {
	case "always-filter":
		return true
	case "filter-when-ipv6-down":
		if p.outbound != nil {
			return p.outbound.IsIPv6Down()
		}
		if p.Resolver != nil && p.Resolver.OutboundDialer() != nil {
			return p.Resolver.OutboundDialer().IsIPv6Down()
		}
		return false
	default:
		return false
	}
}

const maxFailedQueryLogsPerSec = 10

func (p *Pipeline) logFailedQuery(qname, qtype, client, rcode, reason string) {
	if p.logger == nil {
		return
	}
	isFailure := rcode == "SERVFAIL" || rcode == "REFUSED"
	if !isFailure && reason != "" {
		lr := strings.ToLower(reason)
		isFailure = strings.Contains(lr, "timeout") || strings.Contains(lr, "deadline exceeded") || strings.Contains(lr, "all upstreams failed") || strings.Contains(lr, "all parallel upstreams failed")
	}
	if !isFailure {
		return
	}
	nowSec := time.Now().Unix()
	prevSec := p.failLogSec.Load()
	if prevSec != nowSec {
		if p.failLogSec.CompareAndSwap(prevSec, nowSec) {
			dropped := p.failLogDropped.Swap(0)
			p.failLogCount.Store(0)
			if dropped > 0 {
				p.logger.Info("failed query logs rate-limited", "suppressed", dropped)
			}
		}
	}
	if p.failLogCount.Add(1) > maxFailedQueryLogsPerSec {
		p.failLogDropped.Add(1)
		return
	}
	p.logger.Info("dns query failed",
		"qname", qname,
		"qtype", qtype,
		"client", client,
		"rcode", rcode,
		"reason", reason,
	)
}

// Process executes the full query pipeline and returns the DNS response (or nil if silently dropped by RRL).
// Always safe against panics in the hot path.
func (p *Pipeline) Process(ctx context.Context, req *dns.Msg, clientIP netip.Addr, proto string) *dns.Msg {
	return p.ProcessForClient(ctx, req, clientIP, "", proto)
}

// ProcessForClient executes the full query pipeline with an optional DoH/DoT/DoQ ClientID.
func (p *Pipeline) ProcessForClient(ctx context.Context, req *dns.Msg, clientIP netip.Addr, clientID, proto string) *dns.Msg {
	resp, _, _ := p.processWithOrigin(ctx, req, clientIP, clientID, proto)
	return resp
}

// ProcessWire runs the full query pipeline directly on raw DNS wire bytes.
// On wire PacketCache hits (after ACL, rate limit, and filter), it patches TxID, RD,
// 0x20 QNAME case, and RR TTLs directly into dstBuf with zero heap allocations.
func (p *Pipeline) ProcessWire(
	ctx context.Context,
	reqWire []byte,
	clientIP netip.Addr,
	proto string,
	dstBuf []byte,
) (respWire []byte, ok bool) {
	return p.ProcessWireForClient(ctx, reqWire, clientIP, "", proto, dstBuf)
}

// ProcessWireForClient runs the wire pipeline with an optional DoH/DoT/DoQ ClientID.
func (p *Pipeline) ProcessWireForClient(
	ctx context.Context,
	reqWire []byte,
	clientIP netip.Addr,
	clientID string,
	proto string,
	dstBuf []byte,
) (respWire []byte, ok bool) {
	// Drop malformed or QR=1 DNS response packets silently (anti-reflection guard).
	if len(reqWire) < 12 || (reqWire[2]&0x80) != 0 {
		return nil, false
	}
	if p.cacheEnabled && p.Cache != nil {
		if pc := p.Cache.PacketCache(); pc != nil {
			var lowerBuf [256]byte
			if wq, nameLen, parsed := cache.ParseWireQuestion(reqWire, lowerBuf[:]); parsed && wq.Cacheable {
				start := time.Now()
				// Check stages 1-3 (ACL -> rate limit -> filter) without unpacking dns.Msg.
				if p.passPreCacheStages(lowerBuf[:nameLen], wq.QType, clientIP, clientID, proto) {
					authView := ""
					if p.Authority != nil {
						authView = p.Authority.MatchView(clientIP)
					}
					customUps, customKey := p.clientCustomUpstreams(clientIP, clientID)
					cacheView := effectiveCacheView(authView, customKey)
					isTCP := proto != "udp"
					out, qname, rcode, origin, hit, prefetch := pc.GetWire(reqWire, wq, cacheView, isTCP, dstBuf)
					if hit {
						if prefetch && origin == cache.PacketOriginCached && p.Resolver != nil {
							go p.prefetchWire(append([]byte(nil), reqWire...), clientIP, clientID, customUps, customKey, wq.DO, cacheView)
						}
						return p.finishWireHit(out, qname, wq.QType, rcode, origin, clientIP, clientID, proto, start)
					}
				} else {
					// Blocked/rejected by ACL, rate limit, ANY guard, or filter: run standard path for response synthesis & logging.
					return p.processWireFallback(ctx, reqWire, wq, false, clientIP, clientID, proto, dstBuf)
				}
				return p.processWireFallback(ctx, reqWire, wq, true, clientIP, clientID, proto, dstBuf)
			}
		}
	}
	return p.processWireFallback(ctx, reqWire, cache.WireQuestion{}, false, clientIP, clientID, proto, dstBuf)
}

// ProcessMsgToWire serves an already-unpacked dns.Msg (e.g. from miekg/dns UDP/TCP/DoT),
// hitting the wire PacketCache when possible to bypass Authority/Cache.Get/msg.Copy/resp.Pack.
func (p *Pipeline) ProcessMsgToWire(
	ctx context.Context,
	req *dns.Msg,
	clientIP netip.Addr,
	proto string,
	dstBuf []byte,
) (respWire []byte, ok bool) {
	return p.ProcessMsgToWireForClient(ctx, req, clientIP, "", proto, dstBuf)
}

// ProcessMsgToWireForClient serves an already-unpacked dns.Msg with an optional ClientID (e.g. DoT SNI).
func (p *Pipeline) ProcessMsgToWireForClient(
	ctx context.Context,
	req *dns.Msg,
	clientIP netip.Addr,
	clientID string,
	proto string,
	dstBuf []byte,
) (respWire []byte, ok bool) {
	// Drop QR=1 reflection packets silently.
	if req == nil || req.Response {
		return nil, false
	}
	isTCP := proto != "udp"
	customUps, customKey := p.clientCustomUpstreams(clientIP, clientID)
	if p.cacheEnabled && p.Cache != nil && req != nil && len(req.Question) == 1 {
		if pc := p.Cache.PacketCache(); pc != nil {
			q := req.Question[0]
			start := time.Now()
			if p.passPreCacheStagesStr(q.Name, q.Qtype, clientIP, clientID, proto) {
				authView := ""
				if p.Authority != nil {
					authView = p.Authority.MatchView(clientIP)
				}
				cacheView := effectiveCacheView(authView, customKey)
				out, qname, rcode, origin, hit, prefetch := pc.GetWireForMsg(req, cacheView, isTCP, dstBuf)
				if hit {
					if prefetch && origin == cache.PacketOriginCached && p.Resolver != nil {
						wantDO := req.IsEdns0() != nil && req.IsEdns0().Do()
						go p.prefetch(req.Copy(), clientIP, clientID, customUps, customKey, wantDO, cacheView)
					}
					return p.finishWireHit(out, qname, q.Qtype, rcode, origin, clientIP, clientID, proto, start)
				}
			}
		}
	}

	resp, origin, cacheable := p.processWithOrigin(ctx, req, clientIP, clientID, proto)
	if resp == nil {
		return nil, false
	}
	packed, err := packResponseWithGlueStrip(req, resp, proto, dstBuf)
	if err != nil {
		return nil, false
	}

	if cacheable && p.cacheEnabled && p.Cache != nil && !resp.Truncated {
		if pc := p.Cache.PacketCache(); pc != nil {
			ttl, _ := p.Cache.ComputeTTL(resp)
			authView := ""
			if p.Authority != nil {
				authView = p.Authority.MatchView(clientIP)
			}
			cacheView := effectiveCacheView(authView, customKey)
			pc.SetWireForMsg(req, cacheView, isTCP, packed, ttl, origin)
		}
	}
	return packed, true
}

func (p *Pipeline) processWireFallback(
	ctx context.Context,
	reqWire []byte,
	wq cache.WireQuestion,
	allowPacketStore bool,
	clientIP netip.Addr,
	clientID string,
	proto string,
	dstBuf []byte,
) ([]byte, bool) {
	req := msgPool.Get().(*dns.Msg)
	*req = dns.Msg{}
	defer func() {
		*req = dns.Msg{}
		msgPool.Put(req)
	}()

	if err := req.Unpack(reqWire); err != nil {
		return nil, false
	}
	resp, origin, cacheable := p.processWithOrigin(ctx, req, clientIP, clientID, proto)
	if resp == nil {
		return nil, false
	}
	packed, err := packResponseWithGlueStrip(req, resp, proto, dstBuf)
	if err != nil {
		return nil, false
	}

	if allowPacketStore && cacheable && p.cacheEnabled && p.Cache != nil && !resp.Truncated {
		if pc := p.Cache.PacketCache(); pc != nil {
			ttl, _ := p.Cache.ComputeTTL(resp)
			authView := ""
			if p.Authority != nil {
				authView = p.Authority.MatchView(clientIP)
			}
			_, customKey := p.clientCustomUpstreams(clientIP, clientID)
			cacheView := effectiveCacheView(authView, customKey)
			pc.SetWire(reqWire, wq, cacheView, proto != "udp", packed, ttl, origin)
		}
	}
	return packed, true
}

func (p *Pipeline) clientCustomUpstreams(clientIP netip.Addr, clientID string) ([]string, string) {
	if p.Filter == nil {
		return nil, ""
	}
	return p.Filter.ClientUpstreams(clientIP, clientID)
}

func effectiveCacheView(authView, customKey string) string {
	if customKey == "" {
		return authView
	}
	return authView + "|cu:" + customKey
}

// passPreCacheStages runs ACL, rate limit, UDP ANY guard, and Filter.Check without allocating.
// Returns true only when the query is allowed to proceed to Stage 4/5 (authoritative/cache).
func (p *Pipeline) passPreCacheStages(lowerName []byte, qtype uint16, clientIP netip.Addr, clientID, proto string) bool {
	if qtype == dns.TypeAAAA && p.shouldFilterAAAA(clientIP, clientID) {
		return false
	}
	if p.Guard != nil {
		if !p.Guard.CheckACL(clientIP) || !p.Guard.AllowQuery(clientIP) || p.Guard.ShouldRefuseAnyUDP(proto, qtype) {
			return false
		}
	}
	if p.Filter != nil && len(lowerName) > 0 {
		if !p.Filter.IsAllowedBytesForClient(lowerName, clientIP, clientID) {
			return false
		}
	}
	return true
}

func (p *Pipeline) passPreCacheStagesStr(qname string, qtype uint16, clientIP netip.Addr, clientID, proto string) bool {
	if qtype == dns.TypeAAAA && p.shouldFilterAAAA(clientIP, clientID) {
		return false
	}
	if p.Guard != nil {
		if !p.Guard.CheckACL(clientIP) || !p.Guard.AllowQuery(clientIP) || p.Guard.ShouldRefuseAnyUDP(proto, qtype) {
			return false
		}
	}
	if p.Filter != nil {
		dec := p.Filter.CheckQuery(qname, qtype, clientIP, clientID)
		if dec.Action != filter.ActionAllow {
			return false
		}
	}
	return true
}

func (p *Pipeline) finishWireHit(
	out []byte,
	qname string,
	qtype uint16,
	rcode int,
	origin cache.PacketOrigin,
	clientIP netip.Addr,
	clientID string,
	proto string,
	start time.Time,
) ([]byte, bool) {
	if proto == "udp" && p.Guard != nil {
		switch p.Guard.CheckRRL(clientIP, qname, rcode) {
		case security.RRLDrop:
			return nil, false
		case security.RRLTruncate:
			out = truncateWireHeaderOnly(out)
		}
	}
	if p.Stats != nil {
		status := stats.StatusCached
		upstream := "packet_cache"
		if origin == cache.PacketOriginAuthoritative {
			status = stats.StatusAuthoritative
			upstream = "local:authority"
		}
		qtypeStr := dns.TypeToString[qtype]
		if qtypeStr == "" {
			qtypeStr = "UNKNOWN"
		}
		rcodeStr := dns.RcodeToString[rcode]
		if rcodeStr == "" {
			rcodeStr = "UNKNOWN"
		}
		p.Stats.Record(stats.QueryEvent{
			Timestamp: start.UTC(),
			Domain:    qname,
			Type:      qtypeStr,
			Client:    p.clientIPString(clientIP),
			ClientID:  clientID,
			Protocol:  proto,
			Status:    status,
			Rcode:     rcodeStr,
			LatencyMs: float64(time.Since(start).Microseconds()) / 1000.0,
			Upstream:  upstream,
		})
	}
	return out, true
}

// truncateWireHeaderOnly sets TC=1 and strips Answer/Authority/Additional sections in place for RRL slip.
func truncateWireHeaderOnly(wire []byte) []byte {
	if len(wire) < 12 {
		return wire
	}
	// Set TC bit (0x02) in header byte 2 and zero ANCOUNT/NSCOUNT/ARCOUNT.
	wire[2] |= 0x02
	binary.BigEndian.PutUint16(wire[6:8], 0)
	binary.BigEndian.PutUint16(wire[8:10], 0)
	binary.BigEndian.PutUint16(wire[10:12], 0)
	// Keep header + question section.
	off := 12
	for off < len(wire) {
		l := int(wire[off])
		off++
		if l == 0 {
			break
		}
		if l&0xC0 == 0xC0 {
			off++
			break
		}
		off += l
	}
	if off+4 <= len(wire) {
		return wire[:off+4]
	}
	return wire[:12]
}

func (p *Pipeline) clientIPString(ip netip.Addr) string {
	if !ip.IsValid() {
		return ""
	}
	if v, ok := p.ipStrCache.Load(ip); ok {
		return v.(string)
	}
	s := ip.String()
	p.ipStrCache.Store(ip, s)
	return s
}

func (p *Pipeline) processWithOrigin(ctx context.Context, req *dns.Msg, clientIP netip.Addr, clientID, proto string) (*dns.Msg, cache.PacketOrigin, bool) {
	start := time.Now()
	if req == nil || req.Response {
		// Silently drop QR=1 DNS reflection packets.
		return nil, 0, false
	}
	if len(req.Question) == 0 {
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeFormatError)
		return m, 0, false
	}

	// Backpressure protection
	select {
	case p.inflightSem <- struct{}{}:
		defer func() { <-p.inflightSem }()
	default:
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeServerFailure)
		return m, 0, false
	}

	q := req.Question[0]
	qtypeStr := dns.TypeToString[q.Qtype]
	if qtypeStr == "" {
		qtypeStr = "UNKNOWN"
	}
	clientStr := p.clientIPString(clientIP)

	recordWithRule := func(status stats.QueryStatus, rcode int, upstream, reason, ruleSource string, ruleID int64) {
		rcodeStr := dns.RcodeToString[rcode]
		if rcodeStr == "" {
			rcodeStr = "UNKNOWN"
		}
		p.logFailedQuery(q.Name, qtypeStr, clientStr, rcodeStr, reason)
		if p.Stats == nil {
			return
		}
		p.Stats.Record(stats.QueryEvent{
			Timestamp:  start.UTC(),
			Domain:     q.Name,
			Type:       qtypeStr,
			Client:     clientStr,
			ClientID:   clientID,
			Protocol:   proto,
			Status:     status,
			Rcode:      rcodeStr,
			LatencyMs:  float64(time.Since(start).Microseconds()) / 1000.0,
			Upstream:   upstream,
			Reason:     reason,
			RuleSource: ruleSource,
			RuleID:     ruleID,
		})
	}
	record := func(status stats.QueryStatus, rcode int, upstream, reason string) {
		recordWithRule(status, rcode, upstream, reason, "", 0)
	}

	// Stage 1: ACL (silent drop over UDP to avoid reflection/amplification; REFUSED on TCP/DoT/DoH/DoQ)
	if p.Guard != nil && !p.Guard.CheckACL(clientIP) {
		record(stats.StatusBlocked, dns.RcodeRefused, "", "acl_denied")
		if proto == "udp" {
			return nil, 0, false
		}
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeRefused)
		resolver.AttachEDE(req, m, dns.ExtendedErrorCodeProhibited, "client denied by ACL")
		return m, 0, false
	}

	// Stage 2: Per-client IP rate limit + UDP ANY amplification protection
	if p.Guard != nil {
		if !p.Guard.AllowQuery(clientIP) {
			m := new(dns.Msg)
			m.SetRcode(req, dns.RcodeRefused)
			resolver.AttachEDE(req, m, dns.ExtendedErrorCodeProhibited, "rate limit exceeded")
			record(stats.StatusBlocked, m.Rcode, "", "rate_limited")
			return m, 0, false
		}
		if p.Guard.ShouldRefuseAnyUDP(proto, q.Qtype) {
			m := new(dns.Msg)
			m.SetRcode(req, dns.RcodeRefused)
			resolver.AttachEDE(req, m, dns.ExtendedErrorCodeProhibited, "ANY query over UDP refused")
			record(stats.StatusBlocked, m.Rcode, "", "any_udp_refused")
			return m, 0, false
		}
	}

	customUps, customKey := p.clientCustomUpstreams(clientIP, clientID)

	// Stage 3: Domain Filter (DNS rewrites / $important / allowlist / parental / blocklist / Adblock modifiers)
	filterLoading := false
	if p.Filter != nil {
		dec := p.Filter.CheckQuery(q.Name, q.Qtype, clientIP, clientID)
		if dec.Reason == "filter-loading" {
			filterLoading = true
		}
		if dec.Action == filter.ActionBlock {
			m := p.Filter.BuildBlockResponse(req, dec)
			resolver.AttachEDE(req, m, dns.ExtendedErrorCodeFiltered, dec.Reason)
			recordWithRule(stats.StatusBlocked, m.Rcode, "", dec.Reason, dec.RuleSource, dec.RuleID)
			return p.applyRRL(m, clientIP, q.Name, proto), 0, false
		}
		if dec.Action == filter.ActionRewrite && dec.RewriteSpec != nil {
			m := p.Filter.BuildBlockResponse(req, dec)
			// If rewrite synthesized a CNAME for an A/AAAA query, resolve target cleanly.
			if len(m.Answer) == 1 && (q.Qtype == dns.TypeA || q.Qtype == dns.TypeAAAA) && p.Resolver != nil {
				if cn, ok := m.Answer[0].(*dns.CNAME); ok {
					subReq := new(dns.Msg)
					subReq.SetQuestion(cn.Target, q.Qtype)
					subReq.RecursionDesired = true
					if res, err := p.Resolver.ResolveWithOptions(ctx, subReq, resolver.ResolveOptions{
						ClientIP:        clientIP,
						ClientID:        clientID,
						CustomUpstreams: customUps,
						CustomKey:       customKey,
					}); err == nil && res != nil && res.Msg != nil {
						m.Answer = append(m.Answer, res.Msg.Answer...)
					}
				}
			}
			recordWithRule(stats.StatusAllowed, m.Rcode, "dns_rewrite", dec.Reason, dec.RuleSource, dec.RuleID)
			return p.applyRRL(m, clientIP, q.Name, proto), 0, false
		}
		if dec.Action == filter.ActionSafeSearch && dec.RewriteTo != "" {
			m := p.Filter.BuildBlockResponse(req, dec)
			if (q.Qtype == dns.TypeA || q.Qtype == dns.TypeAAAA) && p.Resolver != nil {
				subReq := new(dns.Msg)
				subReq.SetQuestion(dec.RewriteTo, q.Qtype)
				subReq.RecursionDesired = true
				if res, err := p.Resolver.ResolveWithOptions(ctx, subReq, resolver.ResolveOptions{
					ClientIP:        clientIP,
					ClientID:        clientID,
					CustomUpstreams: customUps,
					CustomKey:       customKey,
				}); err == nil && res != nil && res.Msg != nil {
					m.Answer = append(m.Answer, res.Msg.Answer...)
				}
			}
			record(stats.StatusAllowed, m.Rcode, "safe_search", dec.Reason)
			return p.applyRRL(m, clientIP, q.Name, proto), 0, false
		}
	}

	// Stage 3b: AAAA policy filtering (pass | filter-when-ipv6-down | always-filter, with per-client override)
	if q.Qtype == dns.TypeAAAA && p.shouldFilterAAAA(clientIP, clientID) {
		m := new(dns.Msg)
		m.SetReply(req)
		m.RecursionAvailable = true
		m.Rcode = dns.RcodeSuccess
		record(stats.StatusAllowed, dns.RcodeSuccess, "", "aaaa_filtered")
		return p.applyRRL(m, clientIP, q.Name, proto), 0, false
	}

	// Stage 4: Authoritative Zones (split-horizon view aware)
	authView := ""
	if p.Authority != nil {
		authView = p.Authority.MatchView(clientIP)
		if authResp, ok := p.Authority.Lookup(req, clientIP); ok {
			record(stats.StatusAuthoritative, authResp.Rcode, "local:authority", authView)
			return p.applyRRL(authResp, clientIP, q.Name, proto), cache.PacketOriginAuthoritative, true
		}
	}

	// Stage 5: 256-Shard In-Memory LRU Cache (isolated per custom-upstream signature when present)
	cacheView := effectiveCacheView(authView, customKey)
	wantDO := false
	if opt := req.IsEdns0(); opt != nil {
		wantDO = opt.Do()
	}
	if p.cacheEnabled && p.Cache != nil {
		hit := p.Cache.Get(q.Name, q.Qtype, q.Qclass, wantDO, cacheView, req.Id)
		if hit.Hit && hit.Msg != nil {
			if hit.Failure {
				edeCode := hit.EDECode
				if edeCode == 0 {
					edeCode = dns.ExtendedErrorCodeCachedError
				}
				resolver.AttachEDE(req, hit.Msg, edeCode, hit.EDEText)
				record(stats.StatusError, hit.Msg.Rcode, "cache:failure", hit.EDEText)
				return p.applyRRL(hit.Msg, clientIP, q.Name, proto), 0, false
			}
			if hit.Prefetch && p.Resolver != nil && !p.isOverloaded() {
				go p.prefetch(req.Copy(), clientIP, clientID, customUps, customKey, wantDO, cacheView)
			}
			hitReason := ""
			if filterLoading {
				hitReason = "filter-loading"
			}
			record(stats.StatusCached, hit.Msg.Rcode, "cache", hitReason)
			return p.applyRRL(hit.Msg, clientIP, q.Name, proto), cache.PacketOriginCached, !filterLoading
		}
	}

	// Overload shedding (PowerDNS overload-queue-length pattern):
	// When inflight concurrency reaches >= 85%, keep serving PacketCache/Authority/Cache hits,
	// serve stale if available, and shed uncached upstream misses immediately with SERVFAIL.
	if p.isOverloaded() {
		if p.cacheEnabled && p.Cache != nil {
			if stale := p.Cache.GetStale(q.Name, q.Qtype, q.Qclass, wantDO, cacheView, req.Id); stale.Hit && stale.Msg != nil {
				staleCode := dns.ExtendedErrorCodeStaleAnswer
				if stale.Msg.Rcode == dns.RcodeNameError {
					staleCode = dns.ExtendedErrorCodeStaleNXDOMAINAnswer
				}
				resolver.AttachEDE(req, stale.Msg, staleCode, "served stale answer under overload")
				record(stats.StatusCached, stale.Msg.Rcode, "cache:stale", "overload_stale")
				return p.applyRRL(stale.Msg, clientIP, q.Name, proto), cache.PacketOriginCached, false
			}
		}
		p.overloadShedCount.Add(1)
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeServerFailure)
		resolver.AttachEDE(req, m, dns.ExtendedErrorCodeNotReady, "server overloaded")
		record(stats.StatusError, m.Rcode, "", "overload_shed")
		return m, 0, false
	}

	// Stage 6: Recursive / Forwarding Resolver (global, conditional, fallback, or per-client custom upstreams)
	if p.Resolver == nil {
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeServerFailure)
		resolver.AttachEDE(req, m, dns.ExtendedErrorCodeNotReady, "resolver not configured")
		record(stats.StatusError, m.Rcode, "", "no_resolver")
		return m, 0, false
	}

	res, err := p.Resolver.ResolveWithOptions(ctx, req, resolver.ResolveOptions{
		ClientIP:        clientIP,
		ClientID:        clientID,
		CustomUpstreams: customUps,
		CustomKey:       customKey,
	})
	if err != nil || res == nil || res.Msg == nil {
		if p.cacheEnabled && p.Cache != nil {
			if stale := p.Cache.GetStale(q.Name, q.Qtype, q.Qclass, wantDO, cacheView, req.Id); stale.Hit && stale.Msg != nil {
				staleCode := dns.ExtendedErrorCodeStaleAnswer
				if stale.Msg.Rcode == dns.RcodeNameError {
					staleCode = dns.ExtendedErrorCodeStaleNXDOMAINAnswer
				}
				resolver.AttachEDE(req, stale.Msg, staleCode, "served stale answer after upstream failure")
				record(stats.StatusCached, stale.Msg.Rcode, "cache:stale", "serve_stale")
				return p.applyRRL(stale.Msg, clientIP, q.Name, proto), cache.PacketOriginCached, false
			}
		}
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeServerFailure)
		reason := "upstream_error"
		if err != nil {
			reason = err.Error()
		}
		resolver.AttachEDE(req, m, dns.ExtendedErrorCodeNoReachableAuthority, reason)
		if p.cacheEnabled && p.Cache != nil {
			// RFC 9520 failure caching (guard prevents overwriting valid or servable-stale entries).
			p.Cache.SetFailure(q.Name, q.Qtype, q.Qclass, wantDO, cacheView, dns.RcodeServerFailure, dns.ExtendedErrorCodeCachedError, reason)
		}
		record(stats.StatusError, m.Rcode, "", reason)
		return m, 0, false
	}

	upResp := res.Msg

	// RFC 9520: cache upstream SERVFAIL (without overwriting valid/stale entries) and serve stale if available.
	if upResp.Rcode == dns.RcodeServerFailure && p.cacheEnabled && p.Cache != nil {
		if stale := p.Cache.GetStale(q.Name, q.Qtype, q.Qclass, wantDO, cacheView, req.Id); stale.Hit && stale.Msg != nil {
			staleCode := dns.ExtendedErrorCodeStaleAnswer
			if stale.Msg.Rcode == dns.RcodeNameError {
				staleCode = dns.ExtendedErrorCodeStaleNXDOMAINAnswer
			}
			resolver.AttachEDE(req, stale.Msg, staleCode, "served stale answer after upstream SERVFAIL")
			record(stats.StatusCached, stale.Msg.Rcode, "cache:stale", "serve_stale")
			return p.applyRRL(stale.Msg, clientIP, q.Name, proto), cache.PacketOriginCached, false
		}
		edeCode, edeText, hasEDE := resolver.ExtractEDE(upResp)
		if !hasEDE {
			edeCode = dns.ExtendedErrorCodeCachedError
			edeText = "upstream returned SERVFAIL"
			resolver.AttachEDE(req, upResp, dns.ExtendedErrorCodeNoReachableAuthority, edeText)
		}
		p.Cache.SetFailure(q.Name, q.Qtype, q.Qclass, wantDO, cacheView, dns.RcodeServerFailure, edeCode, edeText)
	}

	// Post-resolution security check 1: CNAME cloaking defense
	if p.Filter != nil {
		if cDec := p.Filter.CheckCNAMECloakingForClient(upResp, clientIP, clientID); cDec.Action == filter.ActionBlock {
			m := p.Filter.BuildBlockResponse(req, cDec)
			resolver.AttachEDE(req, m, dns.ExtendedErrorCodeFiltered, cDec.Reason)
			recordWithRule(stats.StatusBlocked, m.Rcode, res.Upstream, cDec.Reason, cDec.RuleSource, cDec.RuleID)
			return p.applyRRL(m, clientIP, q.Name, proto), 0, false
		}
	}

	// Post-resolution security check 2: DNS rebinding protection
	if p.Guard != nil && p.Guard.IsDNSRebinding(q.Name, upResp) {
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeRefused)
		resolver.AttachEDE(req, m, dns.ExtendedErrorCodeProhibited, "DNS rebinding protection")
		record(stats.StatusBlocked, m.Rcode, res.Upstream, "dns_rebinding")
		return m, 0, false
	}

	// Store in sharded RRset cache (skip caching while filter is in fail-open startup mode
	// so blocked domains are blocked immediately once the compiled filter swaps in).
	if !filterLoading && p.cacheEnabled && p.Cache != nil {
		p.Cache.Set(q.Name, q.Qtype, q.Qclass, wantDO, cacheView, upResp)
	}

	fwdReason := ""
	if filterLoading {
		fwdReason = "filter-loading"
	}
	record(stats.StatusForwarded, upResp.Rcode, res.Upstream, fwdReason)
	return p.applyRRL(upResp, clientIP, q.Name, proto), cache.PacketOriginCached, !filterLoading
}

func (p *Pipeline) applyRRL(resp *dns.Msg, clientIP netip.Addr, qname, proto string) *dns.Msg {
	if proto != "udp" || p.Guard == nil || resp == nil {
		return resp
	}
	switch p.Guard.CheckRRL(clientIP, qname, resp.Rcode) {
	case security.RRLDrop:
		return nil
	case security.RRLTruncate:
		trunc := new(dns.Msg)
		trunc.SetReply(resp)
		trunc.Truncated = true
		trunc.Rcode = resp.Rcode
		return trunc
	default:
		return resp
	}
}

func (p *Pipeline) prefetch(req *dns.Msg, clientIP netip.Addr, clientID string, customUps []string, customKey string, wantDO bool, cacheView string) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	res, err := p.Resolver.ResolveWithOptions(ctx, req, resolver.ResolveOptions{
		ClientIP:        clientIP,
		ClientID:        clientID,
		CustomUpstreams: customUps,
		CustomKey:       customKey,
		Prefetch:        true,
	})
	if err != nil || res == nil || res.Msg == nil {
		return
	}
	if len(req.Question) > 0 {
		q := req.Question[0]
		p.Cache.Set(q.Name, q.Qtype, q.Qclass, wantDO, cacheView, res.Msg)
		if pc := p.Cache.PacketCache(); pc != nil {
			res.Msg.Compress = true
			if packed, err := res.Msg.Pack(); err == nil {
				ttl, _ := p.Cache.ComputeTTL(res.Msg)
				pc.SetWireForMsg(req, cacheView, false, packed, ttl, cache.PacketOriginCached)
				pc.SetWireForMsg(req, cacheView, true, packed, ttl, cache.PacketOriginCached)
			}
		}
	}
}

func (p *Pipeline) prefetchWire(reqWire []byte, clientIP netip.Addr, clientID string, customUps []string, customKey string, wantDO bool, cacheView string) {
	req := new(dns.Msg)
	if err := req.Unpack(reqWire); err != nil {
		return
	}
	p.prefetch(req, clientIP, clientID, customUps, customKey, wantDO, cacheView)
}

// isOverloaded returns true once in-flight query occupancy reaches >= 85% of capacity.
func (p *Pipeline) isOverloaded() bool {
	c := cap(p.inflightSem)
	return c > 0 && len(p.inflightSem)*100 >= c*85
}

// OverloadShedCount returns the total number of uncached upstream queries shed under overload.
func (p *Pipeline) OverloadShedCount() uint64 {
	return p.overloadShedCount.Load()
}

// packResponseWithGlueStrip packs resp into dstBuf. For UDP responses exceeding the client's
// advertised payload size, it strips non-OPT Additional records (e.g. glue on MX/SRV/SVCB/HTTPS)
// BEFORE falling back to resp.Truncate(maxSize) + TC=1 (Technitium DnsServer.cs pattern).
func packResponseWithGlueStrip(req, resp *dns.Msg, proto string, dstBuf []byte) ([]byte, error) {
	resp.Compress = true
	if proto != "udp" {
		return resp.PackBuffer(dstBuf[:0])
	}
	maxSize := 512
	if req != nil {
		if opt := req.IsEdns0(); opt != nil && int(opt.UDPSize()) > maxSize {
			maxSize = int(opt.UDPSize())
		}
	}
	packed, err := resp.PackBuffer(dstBuf[:0])
	if err != nil {
		return nil, err
	}
	if len(packed) <= maxSize {
		return packed, nil
	}

	// Strip non-OPT Additional glue records first so large MX/SRV/SVCB/HTTPS answers avoid TC=1 if possible.
	if len(resp.Extra) > 0 {
		var keptExtra []dns.RR
		stripped := false
		for _, rr := range resp.Extra {
			if rr.Header().Rrtype == dns.TypeOPT {
				keptExtra = append(keptExtra, rr)
			} else {
				stripped = true
			}
		}
		if stripped {
			resp.Extra = keptExtra
			packed, err = resp.PackBuffer(dstBuf[:0])
			if err == nil && len(packed) <= maxSize {
				return packed, nil
			}
		}
	}

	resp.Truncate(maxSize)
	return resp.PackBuffer(dstBuf[:0])
}

func remoteAddrToIP(addr net.Addr) netip.Addr {
	if addr == nil {
		return netip.Addr{}
	}
	switch v := addr.(type) {
	case *net.UDPAddr:
		if a, ok := netip.AddrFromSlice(v.IP); ok {
			return a.Unmap()
		}
	case *net.TCPAddr:
		if a, ok := netip.AddrFromSlice(v.IP); ok {
			return a.Unmap()
		}
	default:
		host, _, err := net.SplitHostPort(addr.String())
		if err == nil {
			if a, err := netip.ParseAddr(host); err == nil {
				return a.Unmap()
			}
		}
	}
	return netip.Addr{}
}
