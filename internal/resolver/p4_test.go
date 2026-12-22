package resolver

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/vortex-dns/vortex/internal/config"
)

func makeSelfSignedDoQCert(t testing.TB) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func startMockDoQServer(t testing.TB, answerIP string) (addr string, closeActiveConns func(), stop func()) {
	t.Helper()
	cert := makeSelfSignedDoQCert(t)
	ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"doq"},
		MinVersion:   tls.VersionTLS13,
	}, &quic.Config{MaxIncomingStreams: 256})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var mu sync.Mutex
	var conns []quic.Connection

	go func() {
		for {
			conn, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
			go func(c quic.Connection) {
				for {
					st, err := c.AcceptStream(ctx)
					if err != nil {
						return
					}
					go func(s quic.Stream) {
						defer s.Close()
						var lb [2]byte
						if _, err := io.ReadFull(s, lb[:]); err != nil {
							return
						}
						wire := make([]byte, binary.BigEndian.Uint16(lb[:]))
						if _, err := io.ReadFull(s, wire); err != nil {
							return
						}
						var req dns.Msg
						if err := req.Unpack(wire); err != nil {
							return
						}
						resp := new(dns.Msg)
						resp.SetReply(&req)
						resp.RecursionAvailable = true
						if len(req.Question) > 0 {
							resp.Answer = append(resp.Answer, &dns.A{
								Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
								A:   net.ParseIP(answerIP),
							})
						}
						out, _ := resp.Pack()
						var ol [2]byte
						binary.BigEndian.PutUint16(ol[:], uint16(len(out)))
						_, _ = s.Write(ol[:])
						_, _ = s.Write(out)
					}(st)
				}
			}(conn)
		}
	}()

	closeActive := func() {
		mu.Lock()
		for _, c := range conns {
			_ = c.CloseWithError(0, "simulated peer close")
		}
		conns = nil
		mu.Unlock()
	}
	stop = func() {
		cancel()
		closeActive()
		_ = ln.Close()
	}
	return ln.Addr().String(), closeActive, stop
}

func TestDoQConnectionPoolingAndReconnect(t *testing.T) {
	addr, closeActive, stop := startMockDoQServer(t, "198.51.100.90")
	defer stop()

	up, err := NewUpstream(config.UpstreamConfig{
		Address: "quic://" + addr,
		Name:    "local-doq",
	}, 2*time.Second)
	if err != nil {
		t.Fatalf("NewUpstream: %v", err)
	}
	defer up.Close()
	up.doqTLSConfig = &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"doq"},
		MinVersion:         tls.VersionTLS13,
	}

	// Send 5 sequential queries: must establish only 1 QUIC connection and reuse it 4 times.
	for i := 0; i < 5; i++ {
		req := new(dns.Msg)
		req.SetQuestion("pooled.doq.test.", dns.TypeA)
		req.Id = uint16(100 + i)
		resp, _, err := up.Exchange(context.Background(), req)
		if err != nil {
			t.Fatalf("DoQ query #%d failed: %v", i, err)
		}
		if resp.Id != req.Id || resp.Answer[0].(*dns.A).A.String() != "198.51.100.90" {
			t.Fatalf("unexpected DoQ response: id=%d ans=%v", resp.Id, resp.Answer)
		}
	}

	dials, reuses := up.DoQPoolStats()
	if dials != 1 || reuses != 4 {
		t.Fatalf("expected 1 QUIC dial and 4 reuses, got dials=%d reuses=%d", dials, reuses)
	}

	// Simulate peer closing the idle QUIC connection; next query must transparently reconnect once and succeed!
	closeActive()
	time.Sleep(25 * time.Millisecond)

	req := new(dns.Msg)
	req.SetQuestion("reconnect.doq.test.", dns.TypeA)
	req.Id = 999
	resp, _, err := up.Exchange(context.Background(), req)
	if err != nil {
		t.Fatalf("DoQ reconnect query failed: %v", err)
	}
	if resp.Id != 999 || resp.Answer[0].(*dns.A).A.String() != "198.51.100.90" {
		t.Fatalf("unexpected DoQ reconnect response: %v", resp)
	}
	dials2, _ := up.DoQPoolStats()
	if dials2 != 2 {
		t.Fatalf("expected 2 total QUIC dials after peer close, got %d", dials2)
	}
}

func TestResolverPrefetchDelegationReuse(t *testing.T) {
	var rootHits, leafHits atomic.Int64

	// Mock leaf authoritative server for example.test.
	leafPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	leafAddr := leafPC.LocalAddr().String()
	leafSrv := &dns.Server{
		PacketConn: leafPC,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			leafHits.Add(1)
			m := new(dns.Msg)
			m.SetReply(r)
			m.Authoritative = true
			if len(r.Question) > 0 {
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
					A:   net.ParseIP("203.0.113.44"),
				})
			}
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = leafSrv.ActivateAndServe() }()
	defer leafSrv.Shutdown()

	// Mock root server (should NOT be hit during prefetch when delegation is within grace).
	rootPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rootAddr := rootPC.LocalAddr().String()
	rootSrv := &dns.Server{
		PacketConn: rootPC,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			rootHits.Add(1)
			m := new(dns.Msg)
			m.SetReply(r)
			m.Rcode = dns.RcodeServerFailure
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = rootSrv.ActivateAndServe() }()
	defer rootSrv.Shutdown()

	cfg := config.Default().Resolver
	cfg.Mode = "recursive"
	cfg.DNSSECValidate = false
	cfg.Use0x20 = false
	cfg.QNAMEMinimization = false
	res, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	res.SetRootHints([]string{rootAddr})

	// Seed NSCache with a delegation for example.test. that expired 30s ago (within 5-minute prefetch grace).
	res.nsCache.StoreParentDelegation("example.test.", []string{"ns1.example.test."}, map[string][]string{
		"ns1.example.test.": {leafAddr},
	}, 60, time.Now().Add(-90*time.Second))

	req := new(dns.Msg)
	req.SetQuestion("api.example.test.", dns.TypeA)
	out, err := res.ResolveWithOptions(context.Background(), req, ResolveOptions{
		ClientIP: netip.MustParseAddr("192.168.1.10"),
		Prefetch: true,
	})
	if err != nil {
		t.Fatalf("prefetch resolve failed: %v", err)
	}
	if got := out.Msg.Answer[0].(*dns.A).A.String(); got != "203.0.113.44" {
		t.Fatalf("expected 203.0.113.44, got %s", got)
	}
	if rootHits.Load() != 0 {
		t.Fatalf("expected 0 root queries on prefetch delegation reuse, got %d", rootHits.Load())
	}
	if leafHits.Load() != 1 || res.RecursiveStats().PrefetchReuses != 1 {
		t.Fatalf("expected leafHits=1 and PrefetchReuses=1, got leaf=%d reuses=%d",
			leafHits.Load(), res.RecursiveStats().PrefetchReuses)
	}
}

func TestAttachAndExtractEDE(t *testing.T) {
	// Without EDNS0 on request, EDE MUST NOT be attached (RFC 8914 §2).
	reqNoEDNS := new(dns.Msg)
	reqNoEDNS.SetQuestion("example.com.", dns.TypeA)
	respNoEDNS := new(dns.Msg)
	respNoEDNS.SetRcode(reqNoEDNS, dns.RcodeRefused)
	AttachEDE(reqNoEDNS, respNoEDNS, dns.ExtendedErrorCodeFiltered, "blocklist")
	if _, _, ok := ExtractEDE(respNoEDNS); ok {
		t.Fatal("EDE must not be attached when request lacks EDNS0 OPT")
	}

	// With EDNS0 on request, EDE is attached and deduplicated.
	reqEDNS := new(dns.Msg)
	reqEDNS.SetQuestion("example.com.", dns.TypeA)
	reqEDNS.SetEdns0(1232, false)
	respEDNS := new(dns.Msg)
	respEDNS.SetRcode(reqEDNS, dns.RcodeSuccess)
	AttachEDE(reqEDNS, respEDNS, dns.ExtendedErrorCodeFiltered, "blocklist")
	AttachEDE(reqEDNS, respEDNS, dns.ExtendedErrorCodeFiltered, "duplicate")

	code, text, ok := ExtractEDE(respEDNS)
	if !ok || code != dns.ExtendedErrorCodeFiltered || text != "blocklist" {
		t.Fatalf("unexpected EDE: ok=%v code=%d text=%q", ok, code, text)
	}
}

func BenchmarkDoQPooledExchange(b *testing.B) {
	addr, _, stop := startMockDoQServer(b, "198.51.100.90")
	defer stop()

	up, err := NewUpstream(config.UpstreamConfig{Address: "quic://" + addr, Name: "bench-doq"}, 2*time.Second)
	if err != nil {
		b.Fatal(err)
	}
	defer up.Close()
	up.doqTLSConfig = &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"doq"},
		MinVersion:         tls.VersionTLS13,
	}

	req := new(dns.Msg)
	req.SetQuestion("bench.doq.test.", dns.TypeA)
	// Warm the pooled QUIC connection.
	if _, _, err := up.Exchange(context.Background(), req); err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		req.Id = uint16(i)
		if _, _, err := up.Exchange(context.Background(), req); err != nil {
			b.Fatal(err)
		}
	}
}
