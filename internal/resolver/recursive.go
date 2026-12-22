package resolver

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/netutil"
)

const (
	maxRecursiveSteps         = 32
	maxNSLookupsPerStep       = 3
	maxServersPerQuery        = 4
	prefetchDelegationGrace   = 5 * time.Minute
)

// resolveRecursive iteratively resolves a DNS query starting from the deepest cached
// delegation (or root hints), implementing hardened RFC 9156 QNAME minimization,
// 2-pass bailiwick sanitization, decaying-EWMA server ranking, granular throttling,
// and saved parent-NS fallback.
func (r *Resolver) resolveRecursive(ctx context.Context, origReq *dns.Msg) (*dns.Msg, error) {
	return r.resolveRecursiveWithOptions(ctx, origReq, false)
}

func (r *Resolver) resolveRecursiveWithOptions(ctx context.Context, origReq *dns.Msg, isPrefetch bool) (*dns.Msg, error) {
	cfg := r.cfg.Load()
	maxDepth := cfg.MaxDepth
	if maxDepth <= 0 {
		maxDepth = 16
	}
	if len(origReq.Question) == 0 {
		return nil, errors.New("empty question")
	}
	q := origReq.Question[0]
	wantDO := origReq.IsEdns0() != nil && origReq.IsEdns0().Do()
	return r.iterativeResolve(ctx, dns.Fqdn(q.Name), q.Qtype, q.Qclass, wantDO, maxDepth, isPrefetch, make(map[string]bool))
}

func (r *Resolver) iterativeResolve(
	ctx context.Context,
	targetName string,
	qtype, qclass uint16,
	wantDO bool,
	depth int,
	isPrefetch bool,
	inProgressNS map[string]bool,
) (*dns.Msg, error) {
	if depth <= 0 {
		return nil, errors.New("max recursion depth exceeded")
	}
	cfg := r.cfg.Load()
	timeout := cfg.Timeout.Duration
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	udpClient := &dns.Client{Net: "udp", Timeout: timeout, UDPSize: cfg.EDNS0UDPSize}
	tcpClient := &dns.Client{Net: "tcp", Timeout: timeout}

	targetNorm := strings.ToLower(dns.Fqdn(targetName))
	labels := dns.SplitDomainName(targetNorm)

	// Start from the deepest cached zone cut instead of restarting from root hints on every query.
	// During background prefetch, reuse recently-expired delegations within grace (ResolverPrefetchCache pattern)
	// and fall back cleanly to root hints if the reused servers fail.
	curZone := "."
	var servers []string
	var parentFallback []string
	var reusedStaleDelegation bool

	now := time.Now()
	grace := time.Duration(0)
	if isPrefetch {
		grace = prefetchDelegationGrace
	}
	lookupName := targetNorm
	if qtype == dns.TypeDS && targetNorm != "." {
		// RFC 4035 §3.1.4.1: DS records reside at the parent side of the zone cut,
		// never at the child zone apex. Never start a DS query at a cached child delegation.
		lookupName = parentZoneName(targetNorm)
	}
	if z, del, staleReuse, ok := r.nsCache.LookupDeepestWithGrace(lookupName, now, grace); ok && del != nil {
		// Prefer ChildNS (authoritative apex NS) when known; keep ParentNS as fallback!
		if len(del.ChildNS) > 0 {
			servers = r.resolveNSNames(ctx, del.ChildNS, del.Glue, depth-1, inProgressNS)
			if len(del.ParentNS) > 0 {
				parentFallback = r.resolveNSNames(ctx, del.ParentNS, del.Glue, depth-1, inProgressNS)
			}
		} else if len(del.ParentNS) > 0 {
			servers = r.resolveNSNames(ctx, del.ParentNS, del.Glue, depth-1, inProgressNS)
		}
		if len(servers) > 0 {
			curZone = z
			reusedStaleDelegation = staleReuse
		} else if len(parentFallback) > 0 {
			servers = parentFallback
			parentFallback = nil
			curZone = z
			reusedStaleDelegation = staleReuse
		}
		if isPrefetch && curZone != "." && len(servers) > 0 {
			r.prefetchReuses.Add(1)
		}
	}
	if len(servers) == 0 {
		curZone = "."
		servers = r.getRootHints()
	}

	// RFC 9156 QNAME minimization: start 1 label below curZone.
	zoneLabels := dns.SplitDomainName(curZone)
	minLabelIdx := len(labels) - len(zoneLabels) - 1
	if !cfg.QNAMEMinimization || minLabelIdx < 0 {
		minLabelIdx = 0
	}
	// Coalesce leading underscore labels (RFC 9156 §2.3, e.g. _443._tcp.host).
	minLabelIdx = skipUnderscoreLabels(labels, minLabelIdx)

	qmHops := 0
	visited := make(map[string]bool, 8)
	var cnameChain []dns.RR

	for step := 0; step < maxRecursiveSteps; step++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		isFinal := minLabelIdx <= 0
		var curQName string
		var curQType uint16
		if isFinal {
			curQName = targetNorm
			curQType = qtype
		} else {
			curQName = dns.Fqdn(strings.Join(labels[minLabelIdx:], "."))
			// RFC 9156 §3: A queries have better middlebox/authoritative compatibility than NS.
			curQType = dns.TypeA
		}

		visitKey := curZone + "|" + curQName
		if !isFinal && visited[visitKey] {
			// Loop detected in QNAME minimization -> fall back immediately to full QNAME.
			minLabelIdx = 0
			continue
		}
		visited[visitKey] = true

		req := new(dns.Msg)
		wireName := curQName
		if cfg.Use0x20 {
			wireName = randomize0x20(curQName)
		}
		req.SetQuestion(wireName, curQType)
		req.Question[0].Qclass = qclass
		req.RecursionDesired = false
		req.SetEdns0(cfg.EDNS0UDPSize, wantDO || cfg.DNSSECValidate)

		isRoot := curZone == "."
		resp, err := r.queryRankedServers(ctx, udpClient, tcpClient, req, wireName, curQName, curQType, servers, isRoot, cfg.Use0x20)
		if err != nil && len(parentFallback) > 0 {
			// Saved parent-NS fallback: if child apex NS set is broken/lame, retry parent delegation NS set.
			resp, err = r.queryRankedServers(ctx, udpClient, tcpClient, req, wireName, curQName, curQType, parentFallback, false, cfg.Use0x20)
			if err == nil {
				servers = parentFallback
				parentFallback = nil
			}
		}
		if err != nil {
			if reusedStaleDelegation {
				// Grace-reused delegation failed during prefetch; restart cleanly from root hints.
				reusedStaleDelegation = false
				curZone = "."
				servers = r.getRootHints()
				parentFallback = nil
				minLabelIdx = len(labels) - 1
				if !cfg.QNAMEMinimization || minLabelIdx < 0 {
					minLabelIdx = 0
				}
				minLabelIdx = skipUnderscoreLabels(labels, minLabelIdx)
				continue
			}
			return nil, err
		}

		if len(resp.Question) > 0 {
			resp.Question[0].Name = curQName
		}

		// 2-Pass bailiwick sanitization before trusting or caching any records!
		sanitizeRecursiveResponse(resp, curZone, qclass)

		// If minimized query failed with non-NOERROR (broken ENT handling), fall back to full QNAME.
		if !isFinal && resp.Rcode != dns.RcodeSuccess {
			minLabelIdx = 0
			continue
		}

		// Check if response contains an authoritative answer (or final answer records).
		if resp.Authoritative || len(resp.Answer) > 0 {
			// Cache authoritative apex NS records as ChildNS (preserving ParentNS fallback).
			if resp.Authoritative {
				r.cacheAuthoritativeChildNS(resp, curZone)
			}

			if !isFinal {
				// Intermediate minimized step succeeded without referral; step closer to full QNAME.
				if childZone, refNS, refGlue, ttl := extractBailiwickReferral(resp, curZone, curQName); len(refNS) > 0 {
					r.nsCache.StoreParentDelegation(childZone, refNS, refGlue, ttl, time.Now())
					if nextAddrs := r.resolveNSNames(ctx, refNS, refGlue, depth-1, inProgressNS); len(nextAddrs) > 0 {
						curZone = childZone
						servers = nextAddrs
						parentFallback = nil
					}
				}
				qmHops++
				minLabelIdx = advanceMinLabelIdx(labels, minLabelIdx, qmHops)
				continue
			}

			// Final query answered! Chase CNAME unless caller asked for CNAME or DS (RFC 4035: DS does not follow CNAME).
			if qtype != dns.TypeCNAME && qtype != dns.TypeDS && !hasType(resp.Answer, qtype) {
				if cn := firstCNAME(resp.Answer); cn != nil {
					cnameChain = append(cnameChain, cn)
					subResp, err := r.iterativeResolve(ctx, dns.Fqdn(cn.Target), qtype, qclass, wantDO, depth-1, isPrefetch, inProgressNS)
					if err == nil && subResp != nil {
						subResp.Question[0].Name = targetName
						subResp.Answer = append(cnameChain, subResp.Answer...)
						subResp.RecursionAvailable = true
						return subResp, nil
					}
				}
			}

			if len(cnameChain) > 0 {
				resp.Answer = append(cnameChain, resp.Answer...)
			}
			resp.RecursionAvailable = true
			return resp, nil
		}

		// Referral (strictly bailiwick-checked NS delegation in Authority section)
		childZone, refNS, refGlue, ttl := extractBailiwickReferral(resp, curZone, curQName)
		if len(refNS) > 0 && !(qtype == dns.TypeDS && strings.EqualFold(childZone, targetNorm)) {
			r.nsCache.StoreParentDelegation(childZone, refNS, refGlue, ttl, time.Now())
			nextAddrs := r.resolveNSNames(ctx, refNS, refGlue, depth-1, inProgressNS)
			if len(nextAddrs) > 0 {
				curZone = childZone
				servers = nextAddrs
				parentFallback = nil
				if !isFinal {
					qmHops++
					minLabelIdx = advanceMinLabelIdx(labels, minLabelIdx, qmHops)
				}
				continue
			}
		}

		// No referral and no answer: if minimized, retry with full QNAME; otherwise return response as-is.
		if !isFinal {
			minLabelIdx = 0
			continue
		}
		resp.RecursionAvailable = true
		return resp, nil
	}

	return nil, errors.New("recursive resolution loop limit reached")
}

// queryRankedServers ranks candidate IPs via DecayingSpeedTable, skips throttled IPs
// (falling back to them only if all candidates are throttled), and records RTT & failure feedback.
func (r *Resolver) queryRankedServers(
	ctx context.Context,
	udpClient, tcpClient *dns.Client,
	req *dns.Msg,
	wireName, curQName string,
	curQType uint16,
	candidates []string,
	isRoot bool,
	use0x20 bool,
) (*dns.Msg, error) {
	now := time.Now()
	ranked := r.speeds.RankServers(candidates, now)

	// Partition into unthrottled vs throttled, and skip unreachable IPv6 nameservers immediately
	// when network.ipv6 is disabled or IPv6 recently failed with ENETUNREACH/EHOSTUNREACH.
	outbound := r.OutboundDialer()
	skipV6 := outbound != nil && outbound.ShouldSkipIPv6()
	preferV4 := outbound != nil && outbound.IPv6Mode() == netutil.IPv6PreferIPv4

	activeV4 := make([]string, 0, len(ranked))
	activeV6 := make([]string, 0, len(ranked))
	throttled := make([]string, 0, len(ranked))
	for _, addr := range ranked {
		isV6 := isIPv6HostPort(addr)
		if isV6 && skipV6 {
			continue
		}
		if r.throttle.IsThrottled(addr, curQName, curQType, isRoot, now) {
			throttled = append(throttled, addr)
			continue
		}
		if isV6 {
			activeV6 = append(activeV6, addr)
		} else {
			activeV4 = append(activeV4, addr)
		}
	}
	var order []string
	if preferV4 || skipV6 {
		order = append(activeV4, activeV6...)
	} else {
		order = make([]string, 0, len(activeV4)+len(activeV6))
		order = append(order, activeV4...)
		order = append(order, activeV6...)
	}
	if len(order) == 0 {
		order = throttled
	}
	if len(order) == 0 {
		order = ranked
	}

	limit := len(order)
	if limit > maxServersPerQuery {
		limit = maxServersPerQuery
	}

	var lastErr error
	for i := 0; i < limit; i++ {
		addr := order[i]
		start := time.Now()
		resp, _, err := udpClient.ExchangeContext(ctx, req, addr)
		if err == nil && resp != nil && resp.Truncated {
			resp, _, err = tcpClient.ExchangeContext(ctx, req, addr)
		}
		rtt := time.Since(start)
		tNow := time.Now()

		if err != nil || resp == nil {
			if outbound != nil && err != nil {
				if ip, ok := parseHostPortAddr(addr); ok && ip.Is6() {
					outbound.RecordIPv6Error(ip, err)
				}
			}
			r.speeds.Penalize(addr, tNow)
			r.throttle.RecordFailure(addr, curQName, curQType, ThrottleTimeout, isRoot, false, tNow)
			lastErr = err
			continue
		}
		if outbound != nil {
			if ip, ok := parseHostPortAddr(addr); ok && ip.Is6() {
				outbound.RecordIPv6Success(ip)
			}
		}
		if use0x20 && len(resp.Question) > 0 && resp.Question[0].Name != wireName {
			r.speeds.Penalize(addr, tNow)
			r.throttle.RecordFailure(addr, curQName, curQType, ThrottleParseError, isRoot, false, tNow)
			lastErr = errors.New("0x20 case mismatch from authoritative server")
			continue
		}
		if resp.Rcode == dns.RcodeServerFailure || resp.Rcode == dns.RcodeRefused {
			reason := ThrottleServFail
			if resp.Rcode == dns.RcodeRefused {
				reason = ThrottleRefused
			}
			r.speeds.Penalize(addr, tNow)
			r.throttle.RecordFailure(addr, curQName, curQType, reason, isRoot, false, tNow)
			lastErr = errors.New("authoritative returned " + dns.RcodeToString[resp.Rcode])
			if i+1 < limit {
				continue
			}
			return resp, nil
		}

		// Healthy response: reward speed table & clear consecutive ServerDown count!
		r.speeds.Submit(addr, rtt, tNow)
		r.throttle.ClearIP(addr)
		return resp, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no nameservers reachable")
	}
	return nil, lastErr
}

// resolveNSNames converts NS hostnames into IP:port addresses using in-packet glue,
// cached glue, and bounded out-of-bailiwick A lookups (with self-resolution loop protection).
func (r *Resolver) resolveNSNames(
	ctx context.Context,
	nsNames []string,
	glue map[string][]string,
	depth int,
	inProgressNS map[string]bool,
) []string {
	now := time.Now()
	seenAddr := make(map[string]struct{}, len(nsNames)*2)
	var addrs []string
	var unresolved []string

	appendUnique := func(list []string) {
		for _, a := range list {
			if _, ok := seenAddr[a]; !ok {
				seenAddr[a] = struct{}{}
				addrs = append(addrs, a)
			}
		}
	}

	for _, ns := range nsNames {
		n := strings.ToLower(dns.Fqdn(ns))
		if g := glue[n]; len(g) > 0 {
			appendUnique(g)
			continue
		}
		if cached, ok := r.nsCache.LookupGlue(n, now); ok {
			appendUnique(cached)
			continue
		}
		unresolved = append(unresolved, n)
	}
	if len(addrs) > 0 || depth <= 0 {
		return addrs
	}

	// Resolve up to maxNSLookupsPerStep out-of-bailiwick NS names (clamped against DNS bombs).
	lookups := 0
	for _, nsName := range unresolved {
		if lookups >= maxNSLookupsPerStep {
			break
		}
		if inProgressNS[nsName] {
			continue // break self-resolving NS loop
		}
		inProgressNS[nsName] = true
		lookups++
		sub, err := r.iterativeResolve(ctx, nsName, dns.TypeA, dns.ClassINET, false, depth, false, inProgressNS)
		delete(inProgressNS, nsName)
		if err != nil || sub == nil {
			continue
		}
		var resolved []string
		var minTTL uint32 = 300
		for _, rr := range sub.Answer {
			if a, ok := rr.(*dns.A); ok {
				resolved = append(resolved, net.JoinHostPort(a.A.String(), "53"))
				if a.Hdr.Ttl > 0 && a.Hdr.Ttl < minTTL {
					minTTL = a.Hdr.Ttl
				}
			}
		}
		if len(resolved) > 0 {
			r.nsCache.StoreGlue(nsName, resolved, minTTL, time.Now())
			appendUnique(resolved)
		}
		if len(addrs) >= 2 {
			break
		}
	}
	return addrs
}

// sanitizeRecursiveResponse executes Pass 1 bailiwick & RFC sanity checks on all sections
// so poisoned out-of-bailiwick records and wildcard DNAMEs can never enter Vortex caches.
func sanitizeRecursiveResponse(resp *dns.Msg, zone string, qclass uint16) {
	if resp == nil {
		return
	}
	z := strings.ToLower(dns.Fqdn(zone))

	filterSection := func(rrs []dns.RR, isExtra bool) []dns.RR {
		if len(rrs) == 0 {
			return rrs
		}
		kept := rrs[:0]
		for _, rr := range rrs {
			hdr := rr.Header()
			if hdr.Rrtype == dns.TypeOPT {
				if isExtra {
					kept = append(kept, rr)
				}
				continue
			}
			if hdr.Class != qclass {
				continue
			}
			owner := strings.ToLower(dns.Fqdn(hdr.Name))
			// Bailiwick enforcement: authoritative server for zone may only speak for zone and its subdomains.
			if !isInBailiwick(owner, z) {
				continue
			}
			// RFC 6672 §3.3: reject wildcard-synthesized DNAME records.
			if hdr.Rrtype == dns.TypeDNAME && strings.HasPrefix(owner, "*.") {
				continue
			}
			// RFC 4035: ignore DS records returned by a child zone for its own apex.
			if hdr.Rrtype == dns.TypeDS && owner == z && z != "." {
				continue
			}
			kept = append(kept, rr)
		}
		return kept
	}

	resp.Answer = filterSection(resp.Answer, false)
	resp.Ns = filterSection(resp.Ns, false)
	resp.Extra = filterSection(resp.Extra, true)
}

// extractBailiwickReferral executes Pass 2 validation: extracts a strict downward delegation
// (childZone strictly below curZone and ancestor of curQName) plus in-bailiwick glue.
func extractBailiwickReferral(resp *dns.Msg, curZone, curQName string) (childZone string, nsNames []string, glue map[string][]string, ttl uint32) {
	if resp == nil || len(resp.Ns) == 0 {
		return "", nil, nil, 0
	}
	cz := strings.ToLower(dns.Fqdn(curZone))
	qn := strings.ToLower(dns.Fqdn(curQName))

	var minTTL uint32 = 86400
	nsSet := make(map[string]struct{}, 4)

	for _, rr := range resp.Ns {
		ns, ok := rr.(*dns.NS)
		if !ok {
			continue
		}
		owner := strings.ToLower(dns.Fqdn(ns.Hdr.Name))
		// Delegation must move strictly downward from curZone and remain an ancestor of curQName.
		if owner == cz || !isInBailiwick(owner, cz) || !isInBailiwick(qn, owner) {
			continue
		}
		if childZone == "" || len(owner) > len(childZone) {
			childZone = owner
		}
	}
	if childZone == "" {
		return "", nil, nil, 0
	}

	for _, rr := range resp.Ns {
		ns, ok := rr.(*dns.NS)
		if !ok {
			continue
		}
		if strings.ToLower(dns.Fqdn(ns.Hdr.Name)) != childZone {
			continue
		}
		target := strings.ToLower(dns.Fqdn(ns.Ns))
		if _, dup := nsSet[target]; !dup {
			nsSet[target] = struct{}{}
			nsNames = append(nsNames, target)
		}
		if ns.Hdr.Ttl > 0 && ns.Hdr.Ttl < minTTL {
			minTTL = ns.Hdr.Ttl
		}
	}
	if len(nsNames) == 0 {
		return "", nil, nil, 0
	}

	// Pass 2 glue bailiwick: only accept A glue for listed NS hostnames that are inside curZone/childZone.
	glue = make(map[string][]string)
	for _, rr := range resp.Extra {
		if a, ok := rr.(*dns.A); ok {
			owner := strings.ToLower(dns.Fqdn(a.Hdr.Name))
			if _, wanted := nsSet[owner]; !wanted {
				continue
			}
			if !isInBailiwick(owner, childZone) && !isInBailiwick(owner, cz) {
				continue
			}
			glue[owner] = append(glue[owner], net.JoinHostPort(a.A.String(), "53"))
		}
	}
	if minTTL == 86400 {
		minTTL = 300
	}
	return childZone, nsNames, glue, minTTL
}

func (r *Resolver) cacheAuthoritativeChildNS(resp *dns.Msg, zone string) {
	if resp == nil || zone == "." {
		return
	}
	z := strings.ToLower(dns.Fqdn(zone))
	var nsNames []string
	var minTTL uint32 = 86400
	nsSet := make(map[string]struct{})

	collect := func(rrs []dns.RR) {
		for _, rr := range rrs {
			if ns, ok := rr.(*dns.NS); ok && strings.ToLower(dns.Fqdn(ns.Hdr.Name)) == z {
				t := strings.ToLower(dns.Fqdn(ns.Ns))
				if _, dup := nsSet[t]; !dup {
					nsSet[t] = struct{}{}
					nsNames = append(nsNames, t)
				}
				if ns.Hdr.Ttl > 0 && ns.Hdr.Ttl < minTTL {
					minTTL = ns.Hdr.Ttl
				}
			}
		}
	}
	collect(resp.Answer)
	collect(resp.Ns)
	if len(nsNames) == 0 {
		return
	}
	glue := make(map[string][]string)
	for _, rr := range resp.Extra {
		if a, ok := rr.(*dns.A); ok {
			owner := strings.ToLower(dns.Fqdn(a.Hdr.Name))
			if _, wanted := nsSet[owner]; wanted && isInBailiwick(owner, z) {
				glue[owner] = append(glue[owner], net.JoinHostPort(a.A.String(), "53"))
			}
		}
	}
	if minTTL == 86400 {
		minTTL = 300
	}
	r.nsCache.StoreChildNS(z, nsNames, glue, minTTL, time.Now())
}

// isInBailiwick returns true if name equals zone or is a proper subdomain of zone.
func isInBailiwick(name, zone string) bool {
	if zone == "." {
		return true
	}
	return name == zone || strings.HasSuffix(name, "."+zone)
}

// advanceMinLabelIdx steps +1 label for the first 3 QNAME min hops, then +3 labels,
// coalescing underscore-prefixed labels per RFC 9156 §2.3.
func advanceMinLabelIdx(labels []string, curIdx, hops int) int {
	step := 1
	if hops >= 3 {
		step = 3
	}
	next := curIdx - step
	if next <= 0 {
		return 0
	}
	return skipUnderscoreLabels(labels, next)
}

func skipUnderscoreLabels(labels []string, idx int) int {
	for idx > 0 && idx < len(labels) && strings.HasPrefix(labels[idx], "_") {
		idx--
	}
	return idx
}

func hasType(rrs []dns.RR, t uint16) bool {
	for _, rr := range rrs {
		if rr.Header().Rrtype == t {
			return true
		}
	}
	return false
}

func firstCNAME(rrs []dns.RR) *dns.CNAME {
	for _, rr := range rrs {
		if cn, ok := rr.(*dns.CNAME); ok {
			return cn
		}
	}
	return nil
}

func parseHostPortAddr(hostPort string) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(hostPort)
	if err != nil {
		host = hostPort
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

func isIPv6HostPort(hostPort string) bool {
	ip, ok := parseHostPortAddr(hostPort)
	return ok && ip.Is6()
}
