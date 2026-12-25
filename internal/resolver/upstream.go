package resolver

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/vortex-dns/vortex/internal/config"
	"github.com/vortex-dns/vortex/internal/netutil"
)

// UpstreamStats holds runtime health and performance metrics for a single upstream.
type UpstreamStats struct {
	ID        string   `json:"id,omitempty"`
	Name      string   `json:"name"`
	Address   string   `json:"address"`
	Protocol  string   `json:"protocol"`
	Domains   []string `json:"domains,omitempty"`
	Healthy   bool     `json:"healthy"`
	AvgRTTMs  float64  `json:"avg_rtt_ms"`
	Queries   uint64   `json:"queries"`
	Won       uint64   `json:"won"`
	Cancelled uint64   `json:"cancelled"`
	Errors    uint64   `json:"errors"`
	LastError string   `json:"last_error,omitempty"`
	LastCheck string   `json:"last_check,omitempty"`
}

// Upstream represents a single configured upstream DNS server supporting
// UDP, TCP, DoT (tls://), DoH (https://), DoH3 (h3://), DoQ (quic://), and sdns:// stamps.
type Upstream struct {
	id             string
	name           string
	rawAddr        string
	domains        []string
	proto          string // "udp", "tcp", "dot", "doh", "h3", "doq"
	dialAddr       string // static host:port (or bootstrap IP:port)
	dialHost       string // hostname or static IP
	dialPort       string
	needsBootstrap bool
	bootstrap      *BootstrapResolver
	serverName     string // TLS SNI
	dohURL         string
	timeout        time.Duration
	httpClient     *http.Client
	h3Transport    *http3.Transport
	udpClient      *dns.Client
	tcpClient      *dns.Client
	dotClient      *dns.Client

	// Pooled RFC 7858 DoT (TLS over TCP) connections reused across queries.
	dotMu        sync.Mutex
	dotPool      []*dotPooledConn
	dotClosed    bool
	dotTLSConfig *tls.Config // optional override for tests; nil uses verified TLS 1.2+
	dotDials     atomic.Uint64
	dotReuses    atomic.Uint64

	// Pooled RFC 9250 DoQ QUIC connection (reused across concurrent streams).
	doqMu        sync.Mutex
	doqConn      quic.Connection
	doqTLSConfig *tls.Config // optional override for tests; nil uses verified TLS 1.3
	doqDials     atomic.Uint64
	doqReuses    atomic.Uint64

	healthy     atomic.Bool
	ewmaMicros  atomic.Int64 // exponentially weighted moving average RTT in microseconds
	no0x20Until atomic.Int64 // unix seconds until which 0x20 randomization is skipped for this upstream
	queries     atomic.Uint64
	won         atomic.Uint64
	cancelled   atomic.Uint64
	errCount    atomic.Uint64
	consecFails atomic.Int32

	mu        sync.RWMutex
	lastError string
	lastCheck time.Time
}

// NewUpstream parses an upstream address and initializes its transport client without dynamic bootstrap DNS.
func NewUpstream(cfg config.UpstreamConfig, timeout time.Duration) (*Upstream, error) {
	return NewUpstreamWithBootstrap(cfg, timeout, nil)
}

// NewUpstreamWithBootstrap parses an upstream address (including plain IPs, udp/tcp/tls/https/h3/quic,
// and sdns:// stamps) and wires an optional dynamic BootstrapResolver.
func NewUpstreamWithBootstrap(cfg config.UpstreamConfig, timeout time.Duration, boot *BootstrapResolver) (*Upstream, error) {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	parsed, err := ParseUpstreamAddress(cfg.Address)
	if err != nil {
		return nil, err
	}
	if parsed.IsDefaultRef {
		return nil, fmt.Errorf("default reference '#' cannot be instantiated directly as an upstream")
	}

	name := cfg.Name
	if name == "" {
		name = cfg.Address
	}

	domains := append([]string(nil), parsed.Domains...)
	if len(cfg.Domains) > 0 && len(domains) == 0 {
		domains = append([]string(nil), cfg.Domains...)
	}

	up := &Upstream{
		id:        cfg.ID,
		name:      name,
		rawAddr:   cfg.Address,
		domains:   domains,
		proto:     parsed.Protocol,
		timeout:   timeout,
		bootstrap: boot,
	}
	up.healthy.Store(true)
	up.ewmaMicros.Store(int64(25 * time.Millisecond / time.Microsecond)) // initial 25ms prior

	host := parsed.Host
	port := parsed.Port
	dialHost := host
	if cfg.BootstrapIP != "" {
		dialHost = cfg.BootstrapIP
	} else if parsed.BootstrapIP != "" {
		dialHost = parsed.BootstrapIP
	}
	up.serverName = host
	up.dialHost = dialHost
	up.dialPort = port
	up.dialAddr = net.JoinHostPort(dialHost, port)
	up.needsBootstrap = net.ParseIP(dialHost) == nil

	switch parsed.Protocol {
	case "udp":
		up.udpClient = &dns.Client{Net: "udp", Timeout: timeout, UDPSize: 1232}
		up.tcpClient = &dns.Client{Net: "tcp", Timeout: timeout}

	case "tcp":
		up.tcpClient = &dns.Client{Net: "tcp", Timeout: timeout}

	case "dot":
		up.dotClient = &dns.Client{
			Net:     "tcp-tls",
			Timeout: timeout,
			TLSConfig: &tls.Config{
				ServerName: up.serverName,
				MinVersion: tls.VersionTLS12,
			},
		}

	case "doh":
		up.dohURL = parsed.Address
		tlsCfg := &tls.Config{
			ServerName: up.serverName,
			MinVersion: tls.VersionTLS12,
		}
		var dialCtx func(ctx context.Context, network, addr string) (net.Conn, error)
		if boot != nil && boot.getOutbound() != nil {
			outbound := boot.getOutbound()
			dialCtx = func(ctx context.Context, network, _ string) (net.Conn, error) {
				if !up.needsBootstrap {
					return outbound.DialContext(ctx, network, up.dialAddr)
				}
				ips, derr := boot.LookupIP(ctx, up.dialHost)
				if derr != nil {
					return nil, derr
				}
				return outbound.DialAddrs(ctx, network, ips, up.dialPort)
			}
		} else {
			dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
			dialCtx = func(ctx context.Context, network, _ string) (net.Conn, error) {
				targets, derr := up.resolveDialAddrs(ctx)
				if derr != nil {
					return nil, derr
				}
				var lastErr error
				for _, t := range targets {
					c, cerr := dialer.DialContext(ctx, network, t)
					if cerr == nil {
						return c, nil
					}
					lastErr = cerr
				}
				return nil, lastErr
			}
		}
		tr := &http.Transport{
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          64,
			MaxIdleConnsPerHost:   32,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   timeout,
			ResponseHeaderTimeout: timeout,
			TLSClientConfig:       tlsCfg,
			DialContext:           dialCtx,
		}
		up.httpClient = &http.Client{Transport: tr, Timeout: timeout}

	case "h3":
		up.dohURL = "https://" + strings.TrimPrefix(parsed.Address, "h3://")
		h3tr := &http3.Transport{
			TLSClientConfig: &tls.Config{
				ServerName: up.serverName,
				MinVersion: tls.VersionTLS13,
			},
			QUICConfig: &quic.Config{
				HandshakeIdleTimeout: timeout,
				MaxIdleTimeout:       60 * time.Second,
				KeepAlivePeriod:      20 * time.Second,
			},
			Dial: func(ctx context.Context, _ string, tlsCfg *tls.Config, qcfg *quic.Config) (quic.EarlyConnection, error) {
				target, derr := up.resolveDialAddr(ctx)
				if derr != nil {
					return nil, derr
				}
				return quic.DialAddrEarly(ctx, target, tlsCfg, qcfg)
			},
		}
		up.h3Transport = h3tr
		up.httpClient = &http.Client{Transport: h3tr, Timeout: timeout}

	case "doq":
		// Pooled QUIC connection dialed lazily on first query.

	default:
		return nil, fmt.Errorf("unsupported upstream protocol %q", parsed.Protocol)
	}

	return up, nil
}

func (u *Upstream) resolveDialAddrs(ctx context.Context) ([]string, error) {
	if !u.needsBootstrap || u.bootstrap == nil {
		return []string{u.dialAddr}, nil
	}
	ips, err := u.bootstrap.LookupIP(ctx, u.dialHost)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, net.JoinHostPort(ip.String(), u.dialPort))
	}
	return out, nil
}

func (u *Upstream) resolveDialAddr(ctx context.Context) (string, error) {
	addrs, err := u.resolveDialAddrs(ctx)
	if err != nil {
		return "", err
	}
	return addrs[0], nil
}

func (u *Upstream) exchangeMultiAddr(ctx context.Context, req *dns.Msg, fn func(target string) (*dns.Msg, error)) (*dns.Msg, error) {
	targets, err := u.resolveDialAddrs(ctx)
	if err != nil {
		return nil, err
	}
	var outbound *netutil.OutboundDialer
	if u.bootstrap != nil {
		outbound = u.bootstrap.getOutbound()
	}
	var lastErr error
	for _, target := range targets {
		resp, err := fn(target)
		if err == nil && resp != nil {
			if outbound != nil {
				if ip, ok := parseHostPortAddr(target); ok && ip.Is6() {
					outbound.RecordIPv6Success(ip)
				}
			}
			return resp, nil
		}
		if outbound != nil && err != nil {
			if ip, ok := parseHostPortAddr(target); ok && ip.Is6() {
				outbound.RecordIPv6Error(ip, err)
			}
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

// Exchange sends a DNS query to this upstream and updates EWMA latency and health state.
func (u *Upstream) Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, time.Duration, error) {
	start := time.Now()
	u.queries.Add(1)

	var (
		resp *dns.Msg
		err  error
	)

	switch u.proto {
	case "udp":
		resp, err = u.exchangeMultiAddr(ctx, req, func(target string) (*dns.Msg, error) {
			r, _, e := u.udpClient.ExchangeContext(ctx, req, target)
			if e == nil && r != nil && r.Truncated {
				r, _, e = u.tcpClient.ExchangeContext(ctx, req, target)
			}
			return r, e
		})
	case "tcp":
		resp, err = u.exchangeMultiAddr(ctx, req, func(target string) (*dns.Msg, error) {
			r, _, e := u.tcpClient.ExchangeContext(ctx, req, target)
			return r, e
		})
	case "dot":
		resp, err = u.exchangeDoT(ctx, req)
	case "doh", "h3":
		resp, err = u.exchangeDoH(ctx, req)
	case "doq":
		resp, err = u.exchangeDoQ(ctx, req)
	default:
		err = errors.New("unknown upstream protocol")
	}

	rtt := time.Since(start)
	if err != nil || resp == nil {
		// If cancelled by our own parallel race winner, count separately — never as an error or health failure!
		if errors.Is(err, context.Canceled) || ctx.Err() == context.Canceled {
			u.cancelled.Add(1)
			return nil, rtt, context.Canceled
		}
		u.recordFailure(err)
		if u.needsBootstrap && u.bootstrap != nil {
			u.bootstrap.Invalidate(u.dialHost)
		}
		if err == nil {
			err = errors.New("empty upstream response")
		}
		return nil, rtt, err
	}
	// Slower UDP response arrived after the parallel race already won and cancelled ctx.
	if ctx.Err() == context.Canceled {
		u.cancelled.Add(1)
		return nil, rtt, context.Canceled
	}

	if resp.Rcode == dns.RcodeServerFailure {
		// SERVFAIL is a real upstream error (count in Errors without degrading healthy on a single bad domain).
		u.errCount.Add(1)
		u.mu.Lock()
		u.lastError = "upstream returned SERVFAIL"
		u.lastCheck = time.Now().UTC()
		u.mu.Unlock()
		return resp, rtt, nil
	}

	u.recordSuccess(rtt)
	return resp, rtt, nil
}

// ExchangeWith0x20 sends req to this upstream, applying RFC draft-vixie-dnsext-dns0x20
// case randomization ONLY to the outgoing wire query when use0x20 is true and this upstream
// is not in a 1-hour non-0x20 cooldown. If the upstream does not echo the randomized case,
// it records a 1-hour cooldown for this upstream and transparently retries once without 0x20.
func (u *Upstream) ExchangeWith0x20(ctx context.Context, req *dns.Msg, use0x20 bool) (*dns.Msg, time.Duration, error) {
	if !use0x20 || req == nil || len(req.Question) == 0 {
		return u.Exchange(ctx, req)
	}
	if time.Now().Unix() < u.no0x20Until.Load() {
		return u.Exchange(ctx, req)
	}

	origName := req.Question[0].Name
	randomized := randomize0x20(origName)
	q0x20 := req.Copy()
	q0x20.Question[0].Name = randomized

	resp, rtt, err := u.Exchange(ctx, q0x20)
	if err != nil || resp == nil {
		return resp, rtt, err
	}
	if len(resp.Question) > 0 {
		echoed := resp.Question[0].Name
		if !strings.EqualFold(echoed, randomized) {
			return nil, rtt, errors.New("upstream question name mismatch")
		}
		if echoed != randomized {
			// Upstream altered/lowercased the 0x20 case instead of echoing it:
			// remember for 1 hour and retry once cleanly without 0x20 instead of returning SERVFAIL.
			u.no0x20Until.Store(time.Now().Add(time.Hour).Unix())
			qPlain := req.Copy()
			qPlain.Question[0].Name = strings.ToLower(origName)
			return u.Exchange(ctx, qPlain)
		}
	}
	return resp, rtt, nil
}

// RecordWin increments the count of queries where this upstream delivered the winning answer.
func (u *Upstream) RecordWin() {
	u.won.Add(1)
}

func (u *Upstream) exchangeDoH(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	wire, err := req.Pack()
	if err != nil {
		return nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, u.dohURL, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/dns-message")
	httpReq.Header.Set("Accept", "application/dns-message")

	httpResp, err := u.httpClient.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer httpResp.Body.Close()

	if httpResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH HTTP status %d", httpResp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(httpResp.Body, 65536))
	if err != nil {
		return nil, err
	}
	resp := new(dns.Msg)
	if err := resp.Unpack(body); err != nil {
		return nil, fmt.Errorf("DoH unpack: %w", err)
	}
	return resp, nil
}

// Close releases pooled upstream transport resources (such as DoT TLS sockets, DoQ QUIC connections, HTTP/3, and idle HTTP sockets).
func (u *Upstream) Close() {
	if u.h3Transport != nil {
		_ = u.h3Transport.Close()
	}
	if u.httpClient != nil {
		u.httpClient.CloseIdleConnections()
	}
	u.dotMu.Lock()
	u.dotClosed = true
	pool := u.dotPool
	u.dotPool = nil
	u.dotMu.Unlock()
	for _, pc := range pool {
		if pc != nil && pc.conn != nil {
			_ = pc.conn.Close()
		}
	}
	u.doqMu.Lock()
	if u.doqConn != nil {
		_ = u.doqConn.CloseWithError(0, "upstream closed")
		u.doqConn = nil
	}
	u.doqMu.Unlock()
}

const (
	dotMaxIdleConns = 8
	dotMaxIdleAge   = 45 * time.Second
)

type dotPooledConn struct {
	conn     *dns.Conn
	target   string
	lastUsed time.Time
}

// DoTPoolStats returns (dials, reuses) for RFC 7858 TLS connection pooling diagnostics and tests.
func (u *Upstream) DoTPoolStats() (dials uint64, reuses uint64) {
	return u.dotDials.Load(), u.dotReuses.Load()
}

func (u *Upstream) getDoTConn() (*dotPooledConn, bool) {
	now := time.Now()
	u.dotMu.Lock()
	for len(u.dotPool) > 0 {
		n := len(u.dotPool) - 1
		pc := u.dotPool[n]
		u.dotPool[n] = nil
		u.dotPool = u.dotPool[:n]
		if pc == nil || pc.conn == nil {
			continue
		}
		if now.Sub(pc.lastUsed) > dotMaxIdleAge {
			_ = pc.conn.Close()
			continue
		}
		u.dotMu.Unlock()
		u.dotReuses.Add(1)
		return pc, true
	}
	u.dotMu.Unlock()
	return nil, false
}

func (u *Upstream) putDoTConn(pc *dotPooledConn) {
	if pc == nil || pc.conn == nil {
		return
	}
	pc.lastUsed = time.Now()
	u.dotMu.Lock()
	if u.dotClosed || len(u.dotPool) >= dotMaxIdleConns {
		u.dotMu.Unlock()
		_ = pc.conn.Close()
		return
	}
	u.dotPool = append(u.dotPool, pc)
	u.dotMu.Unlock()
}

func (u *Upstream) dialDoTConn(ctx context.Context) (*dotPooledConn, error) {
	targets, err := u.resolveDialAddrs(ctx)
	if err != nil {
		return nil, err
	}
	var outbound *netutil.OutboundDialer
	if u.bootstrap != nil {
		outbound = u.bootstrap.getOutbound()
	}
	tlsBase := u.dotTLSConfig
	if tlsBase == nil {
		tlsBase = &tls.Config{
			ServerName: u.serverName,
			MinVersion: tls.VersionTLS12,
		}
	}

	dialTimeout := u.timeout
	if dialTimeout <= 0 {
		dialTimeout = 3 * time.Second
	}
	var lastErr error
	for _, target := range targets {
		dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
		var rawConn net.Conn
		var derr error
		if outbound != nil {
			rawConn, derr = outbound.DialContext(dialCtx, "tcp", target)
		} else {
			d := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
			rawConn, derr = d.DialContext(dialCtx, "tcp", target)
		}
		if derr != nil {
			cancel()
			if outbound != nil {
				if ip, ok := parseHostPortAddr(target); ok && ip.Is6() {
					outbound.RecordIPv6Error(ip, derr)
				}
			}
			lastErr = derr
			if ctx.Err() != nil {
				break
			}
			continue
		}
		if tc, ok := rawConn.(*net.TCPConn); ok {
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(30 * time.Second)
			_ = tc.SetNoDelay(true)
		}
		tlsConn := tls.Client(rawConn, tlsBase.Clone())
		if herr := tlsConn.HandshakeContext(dialCtx); herr != nil {
			cancel()
			_ = rawConn.Close()
			lastErr = herr
			if ctx.Err() != nil {
				break
			}
			continue
		}
		cancel()
		if outbound != nil {
			if ip, ok := parseHostPortAddr(target); ok && ip.Is6() {
				outbound.RecordIPv6Success(ip)
			}
		}
		u.dotDials.Add(1)
		return &dotPooledConn{
			conn:     &dns.Conn{Conn: tlsConn, UDPSize: 1232},
			target:   target,
			lastUsed: time.Now(),
		}, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no DoT dial targets available")
	}
	return nil, lastErr
}

// exchangeDoT implements RFC 7858 DNS over TLS with pooled persistent TLS connections
// and a single transparent retry if a pooled idle connection was closed by the peer.
func (u *Upstream) exchangeDoT(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	for attempt := 0; attempt < 2; attempt++ {
		pc, reused := u.getDoTConn()
		if pc == nil {
			var err error
			pc, err = u.dialDoTConn(ctx)
			if err != nil {
				return nil, err
			}
		}
		resp, _, err := u.dotClient.ExchangeWithConnContext(ctx, req, pc.conn)
		if err == nil && resp != nil {
			u.putDoTConn(pc)
			return resp, nil
		}
		_ = pc.conn.Close()
		// Retry once on a fresh TLS connection if the pooled idle socket was closed by the peer.
		if !reused || ctx.Err() != nil {
			return nil, err
		}
	}
	return nil, errors.New("DoT exchange failed after pooled retry")
}

// DoQPoolStats returns (dials, reuses) for RFC 9250 QUIC connection pooling diagnostics and tests.
func (u *Upstream) DoQPoolStats() (dials uint64, reuses uint64) {
	return u.doqDials.Load(), u.doqReuses.Load()
}

func (u *Upstream) getDoQConn(ctx context.Context) (conn quic.Connection, reused bool, err error) {
	u.doqMu.Lock()
	if u.doqConn != nil && u.doqConn.Context().Err() == nil {
		c := u.doqConn
		u.doqMu.Unlock()
		u.doqReuses.Add(1)
		return c, true, nil
	}
	if u.doqConn != nil {
		_ = u.doqConn.CloseWithError(0, "stale")
		u.doqConn = nil
	}
	u.doqMu.Unlock()

	dialCtx, cancel := context.WithTimeout(ctx, u.timeout)
	defer cancel()

	target, err := u.resolveDialAddr(dialCtx)
	if err != nil {
		return nil, false, fmt.Errorf("DoQ bootstrap: %w", err)
	}

	tlsConf := u.doqTLSConfig
	if tlsConf == nil {
		tlsConf = &tls.Config{
			ServerName: u.serverName,
			NextProtos: []string{"doq"},
			MinVersion: tls.VersionTLS13,
		}
	}
	dialed, err := quic.DialAddr(dialCtx, target, tlsConf, &quic.Config{
		HandshakeIdleTimeout: u.timeout,
		MaxIdleTimeout:       60 * time.Second,
		KeepAlivePeriod:      20 * time.Second,
	})
	if err != nil {
		return nil, false, fmt.Errorf("DoQ dial: %w", err)
	}
	u.doqDials.Add(1)

	u.doqMu.Lock()
	if u.doqConn != nil && u.doqConn.Context().Err() == nil {
		// Another goroutine raced and established a healthy pooled connection first.
		existing := u.doqConn
		u.doqMu.Unlock()
		_ = dialed.CloseWithError(0, "duplicate")
		u.doqReuses.Add(1)
		return existing, true, nil
	}
	u.doqConn = dialed
	u.doqMu.Unlock()
	return dialed, false, nil
}

func (u *Upstream) dropDoQConn(bad quic.Connection) {
	u.doqMu.Lock()
	if u.doqConn == bad {
		u.doqConn = nil
	}
	u.doqMu.Unlock()
	if bad != nil {
		_ = bad.CloseWithError(0, "reset")
	}
}

// exchangeDoQ implements RFC 9250 DNS over QUIC with pooled QUIC connection reuse
// and a single transparent retry if a pooled idle connection was closed by the peer.
func (u *Upstream) exchangeDoQ(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	qCopy := req.Copy()
	origID := qCopy.Id
	// RFC 9250 §4.2.1: Message ID MUST be set to 0 for DoQ.
	qCopy.Id = 0
	wire, err := qCopy.Pack()
	if err != nil {
		return nil, err
	}

	frame := make([]byte, 2+len(wire))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(wire)))
	copy(frame[2:], wire)

	for attempt := 0; attempt < 2; attempt++ {
		conn, reused, err := u.getDoQConn(ctx)
		if err != nil {
			return nil, err
		}
		resp, err := u.exchangeDoQStream(ctx, conn, frame, origID)
		if err == nil {
			return resp, nil
		}
		u.dropDoQConn(conn)
		// Retry once on a fresh QUIC connection only when the failed attempt used a pooled connection.
		if !reused {
			return nil, err
		}
	}
	return nil, errors.New("DoQ exchange failed after reconnect")
}

func (u *Upstream) exchangeDoQStream(ctx context.Context, conn quic.Connection, frame []byte, origID uint16) (*dns.Msg, error) {
	streamCtx, cancel := context.WithTimeout(ctx, u.timeout)
	defer cancel()

	stream, err := conn.OpenStreamSync(streamCtx)
	if err != nil {
		return nil, fmt.Errorf("DoQ open stream: %w", err)
	}
	if deadline, ok := streamCtx.Deadline(); ok {
		_ = stream.SetDeadline(deadline)
	}

	if _, err := stream.Write(frame); err != nil {
		stream.CancelWrite(0)
		return nil, fmt.Errorf("DoQ write: %w", err)
	}
	if err := stream.Close(); err != nil {
		return nil, fmt.Errorf("DoQ close write: %w", err)
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(stream, lenBuf[:]); err != nil {
		return nil, fmt.Errorf("DoQ read len: %w", err)
	}
	respLen := binary.BigEndian.Uint16(lenBuf[:])
	respBuf := make([]byte, respLen)
	if _, err := io.ReadFull(stream, respBuf); err != nil {
		return nil, fmt.Errorf("DoQ read body: %w", err)
	}

	resp := new(dns.Msg)
	if err := resp.Unpack(respBuf); err != nil {
		return nil, fmt.Errorf("DoQ unpack: %w", err)
	}
	resp.Id = origID
	return resp, nil
}

func (u *Upstream) recordSuccess(rtt time.Duration) {
	u.consecFails.Store(0)
	u.healthy.Store(true)
	us := rtt.Microseconds()
	if us < 1 {
		us = 1
	}
	// EWMA with alpha = 0.25
	old := u.ewmaMicros.Load()
	next := (old*3 + us) / 4
	u.ewmaMicros.Store(next)
}

func (u *Upstream) recordFailure(err error) {
	u.errCount.Add(1)
	if u.consecFails.Add(1) >= 3 {
		u.healthy.Store(false)
	}
	u.mu.Lock()
	if err != nil {
		u.lastError = err.Error()
	}
	u.lastCheck = time.Now().UTC()
	u.mu.Unlock()
}

// HealthCheck actively probes the upstream with a root NS query.
func (u *Upstream) HealthCheck(ctx context.Context) bool {
	m := new(dns.Msg)
	m.SetQuestion(".", dns.TypeNS)
	m.RecursionDesired = true
	_, _, err := u.Exchange(ctx, m)
	u.mu.Lock()
	u.lastCheck = time.Now().UTC()
	if err == nil {
		u.lastError = ""
	}
	u.mu.Unlock()
	if err == nil {
		u.healthy.Store(true)
		u.consecFails.Store(0)
		return true
	}
	return false
}

// Stats returns a snapshot of upstream health and latency metrics.
func (u *Upstream) Stats() UpstreamStats {
	u.mu.RLock()
	lastErr := u.lastError
	lastCheck := ""
	if !u.lastCheck.IsZero() {
		lastCheck = u.lastCheck.Format(time.RFC3339)
	}
	u.mu.RUnlock()
	return UpstreamStats{
		ID:        u.id,
		Name:      u.name,
		Address:   u.rawAddr,
		Protocol:  u.proto,
		Domains:   append([]string(nil), u.domains...),
		Healthy:   u.healthy.Load(),
		AvgRTTMs:  float64(u.ewmaMicros.Load()) / 1000.0,
		Queries:   u.queries.Load(),
		Won:       u.won.Load(),
		Cancelled: u.cancelled.Load(),
		Errors:    u.errCount.Load(),
		LastError: lastErr,
		LastCheck: lastCheck,
	}
}
