package netutil

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestHappyEyeballsFallsBackFromUnreachableIPv6ToIPv4(t *testing.T) {
	// Start an IPv4-only HTTP server.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("||ads.example.com^\n"))
	}))
	srv.Listener = ln
	srv.Start()
	defer srv.Close()

	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("split host port: %v", err)
	}

	d := NewOutboundDialer(IPv6Auto)
	d.SetStagger(250 * time.Millisecond)

	var v6Attempts, v4Attempts atomic.Int32
	// Custom resolver returns unreachable IPv6 FIRST, working IPv4 SECOND.
	d.SetLookupFunc(func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{
			netip.MustParseAddr("2606:50c0:8001::154"),
			netip.MustParseAddr("127.0.0.1"),
		}, nil
	})
	d.SetRawDialFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
		h, _, _ := net.SplitHostPort(addr)
		ip := netip.MustParseAddr(h)
		if ip.Is6() {
			v6Attempts.Add(1)
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ENETUNREACH}
		}
		v4Attempts.Add(1)
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp4", addr)
	})

	client := d.NewHTTPClient(5*time.Second, nil)
	start := time.Now()
	resp, err := client.Get("http://dualstack.test:" + port + "/list.txt")
	if err != nil {
		t.Fatalf("expected Happy Eyeballs fallback to IPv4 to succeed, got: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "ads.example.com") {
		t.Fatalf("unexpected body: %q", string(body))
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("expected immediate fast-fail to IPv4 without waiting stagger, took %v", elapsed)
	}
	if v6Attempts.Load() != 1 || v4Attempts.Load() != 1 {
		t.Fatalf("expected 1 IPv6 attempt and 1 IPv4 attempt, got v6=%d v4=%d", v6Attempts.Load(), v4Attempts.Load())
	}

	// IPv6 should now be marked down for 5 minutes: second request must go straight to IPv4 (0 new IPv6 dials).
	if !d.IPv6Tracker().IsDown(time.Now()) {
		t.Fatalf("expected IPv6 tracker to be marked down after ENETUNREACH")
	}
	resp2, err := client.Get("http://dualstack.test:" + port + "/list.txt")
	if err != nil {
		t.Fatalf("second request failed: %v", err)
	}
	resp2.Body.Close()
	if v6Attempts.Load() != 1 {
		t.Fatalf("expected IPv6 to be skipped during 5m cooldown, got v6 attempts=%d", v6Attempts.Load())
	}
}

func TestHappyEyeballsBothFamiliesFail(t *testing.T) {
	d := NewOutboundDialer(IPv6Auto)
	d.SetStagger(20 * time.Millisecond)
	d.SetLookupFunc(func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{
			netip.MustParseAddr("2606:50c0:8001::154"),
			netip.MustParseAddr("192.0.2.1"),
		}, nil
	})
	d.SetRawDialFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, errors.New("connection refused")
	})

	_, err := d.DialContext(context.Background(), "tcp", "broken.test:443")
	if err == nil {
		t.Fatalf("expected error when both IPv6 and IPv4 fail")
	}
	if friendly := FriendlyError(err); !strings.Contains(strings.ToLower(friendly), "refused") {
		t.Fatalf("expected friendly refused message, got %q", friendly)
	}
}

func TestIPv6Modes(t *testing.T) {
	d := NewOutboundDialer(IPv6Disable)
	ordered := d.FilterAndOrderAddrs([]netip.Addr{
		netip.MustParseAddr("2606:4700:4700::1111"),
		netip.MustParseAddr("1.1.1.1"),
	})
	if len(ordered) != 1 || !ordered[0].Is4() {
		t.Fatalf("IPv6Disable should keep only IPv4, got %v", ordered)
	}

	d.SetIPv6Mode(IPv6PreferIPv4)
	ordered = d.FilterAndOrderAddrs([]netip.Addr{
		netip.MustParseAddr("2606:4700:4700::1111"),
		netip.MustParseAddr("1.1.1.1"),
	})
	if len(ordered) != 2 || !ordered[0].Is4() || !ordered[1].Is6() {
		t.Fatalf("IPv6PreferIPv4 should order IPv4 first then IPv6, got %v", ordered)
	}
}
