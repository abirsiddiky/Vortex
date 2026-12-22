package filter

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vortex-dns/vortex/internal/config"
	"github.com/vortex-dns/vortex/internal/store"
)

func TestConcurrentServiceTogglesIncrementalOverlay(t *testing.T) {
	dir := t.TempDir()
	st, err := store.OpenSQLite(filepath.Join(dir, "vortex.db"), 4)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()

	// Seed a sizable blocklist (50,000 rules) to prove service toggles do NOT trigger a full Reload.
	var sb strings.Builder
	for i := 0; i < 50000; i++ {
		fmt.Fprintf(&sb, "||ad-%d.example.net^\n", i)
	}
	if err := st.CreateBlocklist(context.Background(), &store.Blocklist{
		Name:      "Large List",
		URL:       "https://example.invalid/large.txt",
		Format:    "adblock",
		Enabled:   true,
		RuleCount: 50000,
		Content:   sb.String(),
	}); err != nil {
		t.Fatalf("seed blocklist: %v", err)
	}

	eng := New(config.Default().Filter, st, nil)
	if err := eng.Reload(context.Background()); err != nil {
		t.Fatalf("initial reload: %v", err)
	}
	initialSnap := eng.snap.Load()

	// Fire 10 rapid concurrent service toggles while answering DNS queries on another goroutine.
	services := []string{"tiktok", "snapchat", "facebook", "instagram", "youtube", "reddit", "discord", "twitch", "netflix", "spotify"}
	stopDNS := make(chan struct{})
	var maxQueryLatency time.Duration
	var latMu sync.Mutex
	var dnsWG sync.WaitGroup
	dnsWG.Add(1)
	go func() {
		defer dnsWG.Done()
		ip := netip.MustParseAddr("192.168.1.10")
		for {
			select {
			case <-stopDNS:
				return
			default:
				t0 := time.Now()
				_ = eng.IsAllowedBytes([]byte("ad-12345.example.net."), ip)
				_ = eng.Check("tiktok.com", ip)
				if d := time.Since(t0); d > maxQueryLatency {
					latMu.Lock()
					if d > maxQueryLatency {
						maxQueryLatency = d
					}
					latMu.Unlock()
				}
			}
		}
	}()

	start := time.Now()
	var wg sync.WaitGroup
	errs := make(chan error, len(services))
	for _, id := range services {
		wg.Add(1)
		go func(svcID string) {
			defer wg.Done()
			if _, err := eng.ToggleBlockedService(context.Background(), svcID, true); err != nil {
				errs <- err
			}
		}(id)
	}
	wg.Wait()
	elapsed := time.Since(start)
	close(stopDNS)
	dnsWG.Wait()
	close(errs)

	for err := range errs {
		t.Fatalf("toggle error: %v", err)
	}

	// Prove the big blocklist snapshot pointer NEVER changed!
	if eng.snap.Load() != initialSnap {
		t.Fatalf("expected big blocklist snapshot pointer to stay untouched during service toggles")
	}
	if len(eng.BlockedServices()) != len(services) {
		t.Fatalf("expected %d blocked services, got %d: %v", len(services), len(eng.BlockedServices()), eng.BlockedServices())
	}
	if dec := eng.Check("tiktok.com", netip.MustParseAddr("192.168.1.10")); dec.Action != ActionBlock {
		t.Fatalf("expected tiktok.com blocked, got %+v", dec)
	}
	// Verify allow rule priority still beats blocked service overlay.
	if err := st.CreateFilterRule(context.Background(), &store.FilterRule{
		Action: "allow", Pattern: "tiktok.com", MatchType: "exact", Enabled: true,
	}); err != nil {
		t.Fatalf("add allow rule: %v", err)
	}
	_ = eng.Reload(context.Background())
	if dec := eng.Check("tiktok.com", netip.MustParseAddr("192.168.1.10")); dec.Action != ActionAllow {
		t.Fatalf("expected custom allow rule to override blocked service, got %+v", dec)
	}
	t.Logf("10 concurrent service toggles on 50K-rule engine finished in %v (max DNS check latency=%v)", elapsed, maxQueryLatency)
}

func BenchmarkToggleBlockedServiceOverlay(b *testing.B) {
	dir := b.TempDir()
	st, err := store.OpenSQLite(filepath.Join(dir, "vortex.db"), 2)
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()

	var sb strings.Builder
	for i := 0; i < 100000; i++ {
		fmt.Fprintf(&sb, "||bench-%d.example.net^\n", i)
	}
	_ = st.CreateBlocklist(context.Background(), &store.Blocklist{
		Name: "100K List", URL: "https://example.invalid/100k.txt", Format: "adblock", Enabled: true, RuleCount: 100000, Content: sb.String(),
	})

	eng := New(config.Default().Filter, st, nil)
	_ = eng.Reload(context.Background())

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = eng.ToggleBlockedService(context.Background(), "tiktok", i%2 == 0)
	}
}

func BenchmarkFullReload100K(b *testing.B) {
	dir := b.TempDir()
	st, err := store.OpenSQLite(filepath.Join(dir, "vortex.db"), 2)
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()

	var sb strings.Builder
	for i := 0; i < 100000; i++ {
		fmt.Fprintf(&sb, "||bench-%d.example.net^\n", i)
	}
	_ = st.CreateBlocklist(context.Background(), &store.Blocklist{
		Name: "100K List", URL: "https://example.invalid/100k.txt", Format: "adblock", Enabled: true, RuleCount: 100000, Content: sb.String(),
	})

	eng := New(config.Default().Filter, st, nil)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = eng.Reload(context.Background())
	}
}
