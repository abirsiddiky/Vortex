package resolver

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/config"
)

func generateTestDoTTLSConfig(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	pool := x509.NewCertPool()
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool.AddCert(parsed)

	srvTLS := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	cliTLS := &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}
	return srvTLS, cliTLS
}

func startTestDoTServer(t *testing.T, srvTLS *tls.Config, closeAfterFirst bool) (string, *atomic.Int64, func()) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatal(err)
	}
	var accepted atomic.Int64
	var wg sync.WaitGroup
	stopCh := make(chan struct{})

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				select {
				case <-stopCh:
					return
				default:
					return
				}
			}
			connNum := accepted.Add(1)
			wg.Add(1)
			go func(c net.Conn, num int64) {
				defer wg.Done()
				defer c.Close()
				dc := &dns.Conn{Conn: c}
				for {
					_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
					req, err := dc.ReadMsg()
					if err != nil {
						return
					}
					resp := new(dns.Msg)
					resp.SetReply(req)
					if len(req.Question) > 0 {
						resp.Answer = append(resp.Answer, &dns.A{
							Hdr: dns.RR_Header{
								Name:   req.Question[0].Name,
								Rrtype: dns.TypeA,
								Class:  dns.ClassINET,
								Ttl:    60,
							},
							A: net.ParseIP("203.0.113.42"),
						})
					}
					if err := dc.WriteMsg(resp); err != nil {
						return
					}
					if closeAfterFirst && num == 1 {
						// Simulate peer dropping idle keepalive connection right after answering.
						return
					}
				}
			}(conn, connNum)
		}
	}()

	cleanup := func() {
		close(stopCh)
		_ = ln.Close()
		wg.Wait()
	}
	return ln.Addr().String(), &accepted, cleanup
}

func TestDoTConnectionPoolingReusesSocket(t *testing.T) {
	srvTLS, cliTLS := generateTestDoTTLSConfig(t)
	addr, accepted, cleanup := startTestDoTServer(t, srvTLS, false)
	defer cleanup()

	up, err := NewUpstream(config.UpstreamConfig{
		Name:    "test-dot",
		Address: "tls://" + addr,
	}, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	up.dotTLSConfig = cliTLS
	defer up.Close()

	const n = 10
	for i := 0; i < n; i++ {
		q := new(dns.Msg)
		q.SetQuestion("pooled.example.com.", dns.TypeA)
		resp, _, err := up.Exchange(context.Background(), q)
		if err != nil {
			t.Fatalf("query #%d failed: %v", i+1, err)
		}
		if len(resp.Answer) != 1 {
			t.Fatalf("query #%d expected 1 answer, got %d", i+1, len(resp.Answer))
		}
	}

	dials, reuses := up.DoTPoolStats()
	if dials != 1 || reuses != n-1 {
		t.Fatalf("expected dials=1 reuses=%d, got dials=%d reuses=%d", n-1, dials, reuses)
	}
	if got := accepted.Load(); got != 1 {
		t.Fatalf("expected server to accept exactly 1 TLS connection, got %d", got)
	}
}

func TestDoTPoolRetriesStalePeerClosedConn(t *testing.T) {
	srvTLS, cliTLS := generateTestDoTTLSConfig(t)
	addr, accepted, cleanup := startTestDoTServer(t, srvTLS, true)
	defer cleanup()

	up, err := NewUpstream(config.UpstreamConfig{
		Name:    "test-dot-stale",
		Address: "tls://" + addr,
	}, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	up.dotTLSConfig = cliTLS
	defer up.Close()

	q := new(dns.Msg)
	q.SetQuestion("retry.example.com.", dns.TypeA)

	// Query 1 establishes connection #1, which the server immediately closes after replying.
	if _, _, err := up.Exchange(context.Background(), q); err != nil {
		t.Fatalf("first query failed: %v", err)
	}
	// Give the peer FIN a moment to arrive so the pooled socket is guaranteed stale.
	time.Sleep(30 * time.Millisecond)

	// Query 2 picks up the stale pooled socket, detects EOF, and transparently retries on a fresh socket.
	resp, _, err := up.Exchange(context.Background(), q)
	if err != nil || len(resp.Answer) != 1 {
		t.Fatalf("second query expected transparent retry success, got err=%v resp=%v", err, resp)
	}
	if got := accepted.Load(); got != 2 {
		t.Fatalf("expected 2 TLS connections (1 initial + 1 retry), got %d", got)
	}
}

func TestDoTPoolConcurrentAndClose(t *testing.T) {
	srvTLS, cliTLS := generateTestDoTTLSConfig(t)
	addr, _, cleanup := startTestDoTServer(t, srvTLS, false)
	defer cleanup()

	up, err := NewUpstream(config.UpstreamConfig{
		Name:    "test-dot-concurrent",
		Address: "tls://" + addr,
	}, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	up.dotTLSConfig = cliTLS

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				q := new(dns.Msg)
				q.SetQuestion("concurrent.example.com.", dns.TypeA)
				if _, _, err := up.Exchange(context.Background(), q); err != nil {
					t.Errorf("concurrent DoT query failed: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()

	dials, reuses := up.DoTPoolStats()
	if reuses == 0 || dials >= 80 {
		t.Fatalf("expected significant TLS connection reuse, got dials=%d reuses=%d", dials, reuses)
	}
	up.Close()
}
