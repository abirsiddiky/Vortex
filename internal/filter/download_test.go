package filter

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/vortex-dns/vortex/internal/config"
	"github.com/vortex-dns/vortex/internal/netutil"
	"github.com/vortex-dns/vortex/internal/store"
)

func TestBlocklistDownloadIPv6FallbackAndDiskCache(t *testing.T) {
	// Bind httptest server to IPv4 ONLY.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	var hits atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		_, _ = w.Write([]byte("||ads.dualstack.test^\n||tracker.dualstack.test^\n"))
	}))
	srv.Listener = ln
	srv.Start()
	defer srv.Close()

	_, port, _ := net.SplitHostPort(ln.Addr().String())

	dir := t.TempDir()
	st, err := store.OpenSQLite(filepath.Join(dir, "vortex.db"), 2)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()

	dialer := netutil.NewOutboundDialer(netutil.IPv6Auto)
	dialer.SetStagger(50 * time.Millisecond)
	// Resolver returns unreachable IPv6 first, working IPv4 second.
	dialer.SetLookupFunc(func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{
			netip.MustParseAddr("2606:50c0:8001::154"),
			netip.MustParseAddr("127.0.0.1"),
		}, nil
	})
	dialer.SetRawDialFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
		h, _, _ := net.SplitHostPort(addr)
		if netip.MustParseAddr(h).Is6() {
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ENETUNREACH}
		}
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp4", addr)
	})

	eng := New(config.Default().Filter, st, nil)
	eng.SetOutboundDialer(dialer)
	eng.SetCacheDir(filepath.Join(dir, "lists"))
	eng.SetVersion("0.1.0-test")
	eng.retryBase = 5 * time.Millisecond

	bl := &store.Blocklist{
		Name:    "DualStack Test List",
		URL:     "http://raw.githubusercontent.test:" + port + "/list.txt",
		Format:  "adblock",
		Enabled: true,
	}
	if err := st.CreateBlocklist(context.Background(), bl); err != nil {
		t.Fatalf("create blocklist: %v", err)
	}

	if err := eng.RefreshBlocklist(context.Background(), bl.ID); err != nil {
		t.Fatalf("expected IPv6->IPv4 fallback download to succeed, got: %v", err)
	}

	got, err := st.GetBlocklist(context.Background(), bl.ID)
	if err != nil {
		t.Fatalf("get blocklist: %v", err)
	}
	if got.State != "ok" || got.RuleCount != 2 || got.LastError != "" || got.LastSuccessAt == nil {
		t.Fatalf("unexpected blocklist state after download: %+v", got)
	}
	if dec := eng.Check("ads.dualstack.test", netip.MustParseAddr("10.0.0.1")); dec.Action != ActionBlock {
		t.Fatalf("expected ads.dualstack.test to be blocked, got %+v", dec)
	}

	// Second refresh should get HTTP 304 Not Modified via ETag.
	if err := eng.RefreshBlocklist(context.Background(), bl.ID); err != nil {
		t.Fatalf("conditional 304 refresh failed: %v", err)
	}

	// Cold startup test: clear SQLite content, verify disk cache still hydrates rules on Reload!
	got.Content = ""
	if err := st.UpdateBlocklist(context.Background(), got); err != nil {
		t.Fatalf("clear sqlite content: %v", err)
	}
	eng2 := New(config.Default().Filter, st, nil)
	eng2.SetCacheDir(filepath.Join(dir, "lists"))
	if err := eng2.Reload(context.Background()); err != nil {
		t.Fatalf("reload from disk cache: %v", err)
	}
	if dec := eng2.Check("tracker.dualstack.test", netip.MustParseAddr("10.0.0.1")); dec.Action != ActionBlock {
		t.Fatalf("expected disk-cached list to block tracker.dualstack.test, got %+v", dec)
	}
}

func TestBlocklistBothFamiliesFailRetryBackoffAndPreserveCache(t *testing.T) {
	dir := t.TempDir()
	st, err := store.OpenSQLite(filepath.Join(dir, "vortex.db"), 2)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()

	dialer := netutil.NewOutboundDialer(netutil.IPv6Auto)
	dialer.SetLookupFunc(func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{
			netip.MustParseAddr("2606:50c0:8001::154"),
			netip.MustParseAddr("192.0.2.1"),
		}, nil
	})
	dialer.SetRawDialFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, errors.New("connect: network is unreachable")
	})

	eng := New(config.Default().Filter, st, nil)
	eng.SetOutboundDialer(dialer)
	eng.retryBase = 1 * time.Millisecond

	bl := &store.Blocklist{
		Name:      "Preloaded List",
		URL:       "http://unreachable.test/list.txt",
		Format:    "adblock",
		Enabled:   true,
		RuleCount: 1,
		Content:   "||keepme.example.com^\n",
	}
	if err := st.CreateBlocklist(context.Background(), bl); err != nil {
		t.Fatalf("create blocklist: %v", err)
	}
	_ = eng.Reload(context.Background())

	// First failed refresh -> consec_failures=1, next_retry_at ~ +1m, cached rules preserved!
	if err := eng.RefreshBlocklist(context.Background(), bl.ID); err == nil {
		t.Fatalf("expected refresh to fail when both families fail")
	}
	got, _ := st.GetBlocklist(context.Background(), bl.ID)
	if got.State != "failed" || got.ConsecFailures != 1 || got.NextRetryAt == nil {
		t.Fatalf("expected failed state with backoff after 1st failure, got %+v", got)
	}
	if got.RuleCount != 1 || got.LastErrorFriendly == "" {
		t.Fatalf("expected cached rule count 1 and friendly error, got %+v", got)
	}
	if dec := eng.Check("keepme.example.com", netip.MustParseAddr("10.0.0.1")); dec.Action != ActionBlock {
		t.Fatalf("expected cached rules to keep serving after failed download")
	}

	// Second failure -> consec_failures=2, backoff increases to 5m.
	_ = eng.RefreshBlocklist(context.Background(), bl.ID)
	got2, _ := st.GetBlocklist(context.Background(), bl.ID)
	if got2.ConsecFailures != 2 || got2.NextRetryAt == nil {
		t.Fatalf("expected consec_failures=2, got %+v", got2)
	}
	delay := time.Until(*got2.NextRetryAt)
	if delay < 4*time.Minute || delay > 6*time.Minute {
		t.Fatalf("expected ~5m retry backoff on 2nd failure, got %v", delay)
	}
}

func TestRefreshAllBlocklistsBoundedSummary(t *testing.T) {
	srvOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("||good.example.com^\n"))
	}))
	defer srvOK.Close()

	srvFail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srvFail.Close()

	dir := t.TempDir()
	st, err := store.OpenSQLite(filepath.Join(dir, "vortex.db"), 2)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()

	eng := New(config.Default().Filter, st, nil)
	eng.retryBase = 1 * time.Millisecond

	_ = st.CreateBlocklist(context.Background(), &store.Blocklist{Name: "Good 1", URL: srvOK.URL + "/1", Format: "adblock", Enabled: true})
	_ = st.CreateBlocklist(context.Background(), &store.Blocklist{Name: "Good 2", URL: srvOK.URL + "/2", Format: "adblock", Enabled: true})
	_ = st.CreateBlocklist(context.Background(), &store.Blocklist{Name: "Bad 1", URL: srvFail.URL + "/bad", Format: "adblock", Enabled: true})

	sum := eng.RefreshAllBlocklists(context.Background())
	if sum.Updated != 2 || sum.Failed != 1 {
		t.Fatalf("expected 2 updated and 1 failed, got %+v", sum)
	}
}
