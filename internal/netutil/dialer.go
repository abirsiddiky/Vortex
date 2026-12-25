package netutil

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// IPv6Mode controls outbound IPv6 dialing and DNS resolution policy.
type IPv6Mode int32

const (
	IPv6Auto IPv6Mode = iota
	IPv6PreferIPv4
	IPv6Disable
)

// String returns the config-file representation of an IPv6Mode.
func (m IPv6Mode) String() string {
	switch m {
	case IPv6PreferIPv4:
		return "prefer-ipv4"
	case IPv6Disable:
		return "disable"
	default:
		return "auto"
	}
}

// ParseIPv6Mode parses "auto", "prefer-ipv4", or "disable" (empty defaults to auto).
func ParseIPv6Mode(raw string) (IPv6Mode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "auto":
		return IPv6Auto, nil
	case "prefer-ipv4", "prefer_ipv4", "ipv4":
		return IPv6PreferIPv4, nil
	case "disable", "disabled", "off", "false":
		return IPv6Disable, nil
	default:
		return IPv6Auto, fmt.Errorf("invalid network.ipv6 mode %q (want auto, prefer-ipv4, or disable)", raw)
	}
}

// DefaultIPv6Cooldown is how long IPv6 is bypassed after an unreachable error before re-probing.
const DefaultIPv6Cooldown = 5 * time.Minute

// IPv6Tracker tracks whether outbound IPv6 connectivity recently failed with an unreachable error.
// All operations are lock-free and safe for hot-path checks.
type IPv6Tracker struct {
	downUntil atomic.Int64 // UnixNano timestamp until which IPv6 is considered down
	cooldown  atomic.Int64 // nanoseconds
}

// NewIPv6Tracker creates a lock-free IPv6 reachability tracker.
func NewIPv6Tracker(cooldown time.Duration) *IPv6Tracker {
	if cooldown <= 0 {
		cooldown = DefaultIPv6Cooldown
	}
	t := &IPv6Tracker{}
	t.cooldown.Store(int64(cooldown))
	return t
}

// IsDown reports whether IPv6 is currently within its unreachable cooldown window.
func (t *IPv6Tracker) IsDown(now time.Time) bool {
	if t == nil {
		return false
	}
	until := t.downUntil.Load()
	return until > 0 && now.UnixNano() < until
}

// MarkDown marks IPv6 unreachable for the configured cooldown window (default 5m).
func (t *IPv6Tracker) MarkDown(now time.Time) {
	if t == nil {
		return
	}
	cd := time.Duration(t.cooldown.Load())
	if cd <= 0 {
		cd = DefaultIPv6Cooldown
	}
	t.downUntil.Store(now.Add(cd).UnixNano())
}

// MarkUp clears any IPv6 down state after a successful IPv6 dial or exchange.
func (t *IPv6Tracker) MarkUp() {
	if t == nil {
		return
	}
	t.downUntil.Store(0)
}

// IsNetworkUnreachable returns true when err indicates no route / network unreachable / EAFNOSUPPORT.
func IsNetworkUnreachable(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "network is unreachable") ||
		strings.Contains(msg, "no route to host") ||
		strings.Contains(msg, "address family not supported") ||
		strings.Contains(msg, "cannot assign requested address") ||
		strings.Contains(msg, "unreachable network")
}

// LookupFunc resolves a hostname to one or more IP addresses (both IPv4 and IPv6 when available).
type LookupFunc func(ctx context.Context, host string) ([]netip.Addr, error)

// RawDialFunc dials a concrete network and ip:port address.
type RawDialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// OutboundDialer is the shared outbound dialer and HTTP client factory for Vortex.
// It implements RFC 8305 Happy Eyeballs with fast IPv6->IPv4 fallback and automatic
// 5-minute IPv6 unreachable cooldown so hosts without an IPv6 route never stall or fail.
type OutboundDialer struct {
	mode           atomic.Int32
	ipv6           *IPv6Tracker
	connectTimeout time.Duration
	stagger        time.Duration

	mu      sync.RWMutex
	lookup  LookupFunc
	rawDial RawDialFunc
}

// NewOutboundDialer creates a shared outbound dialer with the given IPv6 policy.
func NewOutboundDialer(mode IPv6Mode) *OutboundDialer {
	d := &OutboundDialer{
		ipv6:           NewIPv6Tracker(DefaultIPv6Cooldown),
		connectTimeout: 10 * time.Second,
		stagger:        250 * time.Millisecond,
	}
	d.mode.Store(int32(mode))
	return d
}

// IPv6Tracker returns the underlying lock-free IPv6 availability tracker.
func (d *OutboundDialer) IPv6Tracker() *IPv6Tracker {
	return d.ipv6
}

// SetIPv6Mode hot-updates the IPv6 dialing mode.
func (d *OutboundDialer) SetIPv6Mode(mode IPv6Mode) {
	d.mode.Store(int32(mode))
	if mode == IPv6Auto {
		// Allow immediate re-probe when switching back to auto.
		d.ipv6.MarkUp()
	}
}

// IPv6Mode returns the active IPv6 policy.
func (d *OutboundDialer) IPv6Mode() IPv6Mode {
	if d == nil {
		return IPv6Auto
	}
	return IPv6Mode(d.mode.Load())
}

// IsIPv6Down reports true when IPv6 is explicitly disabled OR within its unreachable cooldown.
func (d *OutboundDialer) IsIPv6Down() bool {
	if d == nil {
		return false
	}
	if d.IPv6Mode() == IPv6Disable {
		return true
	}
	return d.ipv6.IsDown(time.Now())
}

// SetLookupFunc wires a custom host resolver (e.g., BootstrapResolver.LookupIP)
// so outbound fetches never depend on Vortex itself.
func (d *OutboundDialer) SetLookupFunc(fn LookupFunc) {
	d.mu.Lock()
	d.lookup = fn
	d.mu.Unlock()
}

// SetRawDialFunc overrides the low-level socket dialer (primarily for unit tests).
func (d *OutboundDialer) SetRawDialFunc(fn RawDialFunc) {
	d.mu.Lock()
	d.rawDial = fn
	d.mu.Unlock()
}

// SetStagger overrides the Happy Eyeballs stagger delay (default 250ms).
func (d *OutboundDialer) SetStagger(stagger time.Duration) {
	d.mu.Lock()
	d.stagger = stagger
	d.mu.Unlock()
}

// SetConnectTimeout overrides the per-attempt TCP connect timeout (default 10s).
func (d *OutboundDialer) SetConnectTimeout(t time.Duration) {
	d.mu.Lock()
	d.connectTimeout = t
	d.mu.Unlock()
}

func (d *OutboundDialer) getDeps() (LookupFunc, RawDialFunc, time.Duration, time.Duration) {
	d.mu.RLock()
	l := d.lookup
	r := d.rawDial
	ct := d.connectTimeout
	st := d.stagger
	d.mu.RUnlock()
	if ct <= 0 {
		ct = 10 * time.Second
	}
	if st <= 0 {
		st = 250 * time.Millisecond
	}
	if r == nil {
		nd := &net.Dialer{Timeout: ct, KeepAlive: 30 * time.Second}
		r = nd.DialContext
	}
	return l, r, ct, st
}

// FilterAndOrderAddrs filters and orders candidate IPs according to the active IPv6 policy
// and recent IPv6 reachability state.
func (d *OutboundDialer) FilterAndOrderAddrs(addrs []netip.Addr) []netip.Addr {
	if len(addrs) == 0 {
		return nil
	}
	var v4, v6 []netip.Addr
	seen := make(map[netip.Addr]struct{}, len(addrs))
	for _, a := range addrs {
		if !a.IsValid() {
			continue
		}
		u := a.Unmap()
		if _, dup := seen[u]; dup {
			continue
		}
		seen[u] = struct{}{}
		if u.Is4() {
			v4 = append(v4, u)
		} else {
			v6 = append(v6, u)
		}
	}

	mode := d.IPv6Mode()
	switch mode {
	case IPv6Disable:
		return v4
	case IPv6PreferIPv4:
		return append(v4, v6...)
	default: // IPv6Auto
		if d.ipv6.IsDown(time.Now()) {
			if len(v4) > 0 {
				return v4
			}
			// No IPv4 address exists for this host; still try IPv6 as a last resort.
			return v6
		}
		// Interleave IPv6 and IPv4 per RFC 8305 so Happy Eyeballs tries both families quickly.
		out := make([]netip.Addr, 0, len(v4)+len(v6))
		i4, i6 := 0, 0
		for i6 < len(v6) || i4 < len(v4) {
			if i6 < len(v6) {
				out = append(out, v6[i6])
				i6++
			}
			if i4 < len(v4) {
				out = append(out, v4[i4])
				i4++
			}
		}
		return out
	}
}

// ShouldSkipIPv6 reports whether IPv6 should currently be skipped (disable mode or cooldown active).
func (d *OutboundDialer) ShouldSkipIPv6() bool {
	if d == nil {
		return false
	}
	mode := d.IPv6Mode()
	return mode == IPv6Disable || (mode == IPv6Auto && d.ipv6.IsDown(time.Now()))
}

// RecordIPv6Error marks IPv6 down for 5 minutes if err is a network-unreachable error.
func (d *OutboundDialer) RecordIPv6Error(addr netip.Addr, err error) {
	if d == nil || err == nil || !addr.IsValid() || !addr.Unmap().Is6() {
		return
	}
	if IsNetworkUnreachable(err) {
		d.ipv6.MarkDown(time.Now())
	}
}

// RecordIPv6Success clears any IPv6 down cooldown when an IPv6 connection succeeds.
func (d *OutboundDialer) RecordIPv6Success(addr netip.Addr) {
	if d == nil || !addr.IsValid() || !addr.Unmap().Is6() {
		return
	}
	d.ipv6.MarkUp()
}

// LookupAddrs resolves host via the configured LookupFunc (or system resolver) and orders them
// according to the active IPv6 policy.
func (d *OutboundDialer) LookupAddrs(ctx context.Context, host string) ([]netip.Addr, error) {
	clean := strings.TrimSuffix(strings.TrimSpace(host), ".")
	if clean == "" {
		return nil, errors.New("empty target host")
	}
	if ip, err := netip.ParseAddr(clean); err == nil {
		u := ip.Unmap()
		if u.Is6() && d.IPv6Mode() == IPv6Disable {
			return nil, fmt.Errorf("IPv6 disabled (refusing literal IPv6 %s)", u)
		}
		return []netip.Addr{u}, nil
	}

	lookup, _, _, _ := d.getDeps()
	var (
		raw []netip.Addr
		err error
	)
	if lookup != nil {
		raw, err = lookup(ctx, clean)
	}
	if err != nil || len(raw) == 0 {
		netKind := "ip"
		if d.IPv6Mode() == IPv6Disable {
			netKind = "ip4"
		}
		sysAddrs, serr := net.DefaultResolver.LookupNetIP(ctx, netKind, clean)
		if serr == nil && len(sysAddrs) > 0 {
			raw = sysAddrs
			err = nil
		} else if err == nil {
			err = serr
		}
	}
	if err != nil {
		return nil, err
	}
	ordered := d.FilterAndOrderAddrs(raw)
	if len(ordered) == 0 {
		if d.IPv6Mode() == IPv6Disable {
			return nil, fmt.Errorf("no IPv4 addresses found for %s (IPv6 is disabled)", clean)
		}
		return nil, fmt.Errorf("no usable IP addresses found for %s", clean)
	}
	return ordered, nil
}

// DialContext dials addr (host:port) using RFC 8305 Happy Eyeballs across all resolved addresses,
// immediately falling back to IPv4 on IPv6 unreachable errors and caching IPv6 failure for 5m.
func (d *OutboundDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		_, rawDial, ct, _ := d.getDeps()
		attemptCtx, cancel := context.WithTimeout(ctx, ct)
		defer cancel()
		return rawDial(attemptCtx, network, addr)
	}

	addrs, err := d.LookupAddrs(ctx, host)
	if err != nil {
		return nil, err
	}
	return d.DialAddrs(ctx, network, addrs, port)
}

// DialAddrs dials a pre-resolved ordered slice of IP addresses using Happy Eyeballs staggering.
func (d *OutboundDialer) DialAddrs(ctx context.Context, network string, addrs []netip.Addr, port string) (net.Conn, error) {
	if len(addrs) == 0 {
		return nil, errors.New("no candidate IP addresses to dial")
	}
	_, rawDial, connectTimeout, stagger := d.getDeps()

	if len(addrs) == 1 {
		attemptCtx, cancel := context.WithTimeout(ctx, connectTimeout)
		defer cancel()
		conn, err := rawDial(attemptCtx, network, net.JoinHostPort(addrs[0].String(), port))
		if err != nil {
			d.RecordIPv6Error(addrs[0], err)
			return nil, err
		}
		d.RecordIPv6Success(addrs[0])
		return conn, nil
	}

	// RFC 8305 staggered concurrent dial: start candidate 0 immediately; if it fails fast
	// (e.g. IPv6 ENETUNREACH), launch the next candidate immediately instead of waiting stagger.
	raceCtx, cancelRace := context.WithCancel(ctx)
	defer cancelRace()

	type dialOutcome struct {
		conn net.Conn
		addr netip.Addr
		err  error
	}

	results := make(chan dialOutcome, len(addrs))
	launched := 0
	completed := 0
	var lastErr error

	launch := func(idx int) {
		target := addrs[idx]
		go func() {
			attemptCtx, cancelAttempt := context.WithTimeout(raceCtx, connectTimeout)
			defer cancelAttempt()
			conn, err := rawDial(attemptCtx, network, net.JoinHostPort(target.String(), port))
			if err != nil {
				d.RecordIPv6Error(target, err)
			} else {
				d.RecordIPv6Success(target)
			}
			results <- dialOutcome{conn: conn, addr: target, err: err}
		}()
	}

	launch(0)
	launched = 1

	timer := time.NewTimer(stagger)
	defer timer.Stop()

	for completed < len(addrs) {
		if launched < len(addrs) {
			select {
			case <-ctx.Done():
				cancelRace()
				return nil, ctx.Err()
			case res := <-results:
				completed++
				if res.err == nil && res.conn != nil {
					cancelRace()
					// Drain any other concurrent winners in background so no sockets leak.
					remaining := launched - completed
					if remaining > 0 {
						go func(n int) {
							for i := 0; i < n; i++ {
								if extra := <-results; extra.conn != nil {
									_ = extra.conn.Close()
								}
							}
						}(remaining)
					}
					return res.conn, nil
				}
				lastErr = res.err
				// Fast-fail: launch next candidate immediately without waiting for stagger!
				if launched < len(addrs) {
					launch(launched)
					launched++
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					timer.Reset(stagger)
				}
			case <-timer.C:
				launch(launched)
				launched++
				if launched < len(addrs) {
					timer.Reset(stagger)
				}
			}
		} else {
			select {
			case <-ctx.Done():
				cancelRace()
				return nil, ctx.Err()
			case res := <-results:
				completed++
				if res.err == nil && res.conn != nil {
					cancelRace()
					remaining := launched - completed
					if remaining > 0 {
						go func(n int) {
							for i := 0; i < n; i++ {
								if extra := <-results; extra.conn != nil {
									_ = extra.conn.Close()
								}
							}
						}(remaining)
					}
					return res.conn, nil
				}
				lastErr = res.err
			}
		}
	}

	if lastErr == nil {
		lastErr = errors.New("all connection attempts failed")
	}
	return nil, lastErr
}

// NewHTTPTransport builds a shared, hardened http.Transport using this OutboundDialer.
func (d *OutboundDialer) NewHTTPTransport(tlsCfg *tls.Config) *http.Transport {
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           d.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DisableCompression:    false, // automatic gzip support
	}
	if tlsCfg != nil {
		tr.TLSClientConfig = tlsCfg
	} else {
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	return tr
}

// NewHTTPClient creates an HTTP client backed by this OutboundDialer with bounded timeouts.
func (d *OutboundDialer) NewHTTPClient(timeout time.Duration, tlsCfg *tls.Config) *http.Client {
	if timeout <= 0 {
		timeout = 90 * time.Second
	}
	return &http.Client{
		Transport: d.NewHTTPTransport(tlsCfg),
		Timeout:   timeout,
	}
}

// FriendlyError converts verbose Go network/TLS/HTTP errors into short, actionable messages for the UI.
func FriendlyError(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	lower := strings.ToLower(msg)
	switch {
	case errors.Is(err, context.Canceled):
		return "Download was cancelled."
	case errors.Is(err, context.DeadlineExceeded) || strings.Contains(lower, "timeout") || strings.Contains(lower, "deadline exceeded"):
		return "Connection timed out while contacting the server."
	case IsNetworkUnreachable(err):
		if strings.Contains(msg, "]:") {
			return "Could not reach the server over IPv6 (network unreachable)."
		}
		return "Server network is unreachable."
	case strings.Contains(lower, "connection refused"):
		return "Connection refused by remote server."
	case strings.Contains(lower, "no such host") || strings.Contains(lower, "bootstrap lookup"):
		return "Could not resolve the server hostname."
	case strings.Contains(lower, "x509:") || strings.Contains(lower, "tls:") || strings.Contains(lower, "certificate"):
		return "TLS certificate verification failed."
	case strings.Contains(lower, "http status 404"):
		return "List URL not found (HTTP 404)."
	case strings.Contains(lower, "http status 403") || strings.Contains(lower, "http status 401"):
		return "Access denied by list host (HTTP 401/403)."
	case strings.Contains(lower, "http status 429"):
		return "Rate limited by list host (HTTP 429)."
	case strings.Contains(lower, "http status 5"):
		return "Remote list host returned a server error (HTTP 5xx)."
	case strings.Contains(lower, "html") || strings.Contains(lower, "invalid or corrupt"):
		return "URL returned an invalid or HTML page instead of a blocklist."
	default:
		if len(msg) > 120 {
			return msg[:117] + "..."
		}
		return msg
	}
}
