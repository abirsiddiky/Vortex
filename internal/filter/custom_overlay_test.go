package filter

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/config"
	"github.com/vortex-dns/vortex/internal/store"
)

func TestCustomOverlayUpdatesWithoutTouchingBlocklistSnapshot(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Seed a blocklist containing a blocked game probe domain.
	var sb strings.Builder
	sb.WriteString("0.0.0.0 data-detect.nie.easebar.com\n")
	for i := 0; i < 2000; i++ {
		fmt.Fprintf(&sb, "0.0.0.0 tracker-%d.ads.example\n", i)
	}
	bl := store.Blocklist{
		Name:    "test-large",
		URL:     "https://example.invalid/list.txt",
		Format:  "hosts",
		Enabled: true,
		Content: sb.String(),
	}
	if err := st.CreateBlocklist(ctx, &bl); err != nil {
		t.Fatal(err)
	}

	eng := New(config.FilterConfig{Enabled: true, BlockMode: "zero_ip"}, st, nil)
	if err := eng.Reload(ctx); err != nil {
		t.Fatal(err)
	}

	snapBefore := eng.snap.Load()
	client := netip.MustParseAddr("192.168.1.50")

	// Initially blocked by the subscribed blocklist.
	if dec := eng.Check("data-detect.nie.easebar.com.", client); dec.Action != ActionBlock {
		t.Fatalf("expected initial block, got %+v", dec)
	}

	// Add an allowlist custom rule and apply ONLY the incremental custom overlay.
	allowRule := store.FilterRule{
		Action:    "allow",
		Pattern:   "data-detect.nie.easebar.com",
		MatchType: "exact",
		Enabled:   true,
	}
	if err := st.CreateFilterRule(ctx, &allowRule); err != nil {
		t.Fatal(err)
	}
	if err := eng.ReloadCustomOverlay(ctx); err != nil {
		t.Fatal(err)
	}

	// The heavy blocklist snapshot pointer MUST NOT have been replaced!
	if eng.snap.Load() != snapBefore {
		t.Fatal("ReloadCustomOverlay unexpectedly rebuilt the main blocklist snapshot")
	}

	// Custom allow rule immediately beats the subscribed blocklist.
	if dec := eng.Check("data-detect.nie.easebar.com.", client); dec.Action != ActionAllow {
		t.Fatalf("expected custom allow rule to beat blocklist, got %+v", dec)
	}

	// Add a lightweight DNS rewrite via overlay and verify immediate effect.
	rw := store.DNSRewrite{
		Domain:  "nas.home.lan",
		Answer:  "192.168.1.105",
		Enabled: true,
	}
	if err := st.CreateDNSRewrite(ctx, &rw); err != nil {
		t.Fatal(err)
	}
	if err := eng.ReloadCustomOverlay(ctx); err != nil {
		t.Fatal(err)
	}
	if eng.snap.Load() != snapBefore {
		t.Fatal("ReloadCustomOverlay for DNS rewrite unexpectedly rebuilt main snapshot")
	}
	dec := eng.CheckQuery("nas.home.lan.", dns.TypeA, client, "")
	if dec.Action != ActionRewrite || dec.RewriteSpec == nil || dec.RewriteSpec.Value != "192.168.1.105" {
		t.Fatalf("expected DNS rewrite to 192.168.1.105, got %+v", dec)
	}

	// Unrelated blocklist entries still remain blocked.
	if dec := eng.Check("tracker-42.ads.example.", client); dec.Action != ActionBlock {
		t.Fatalf("expected tracker-42.ads.example to remain blocked, got %+v", dec)
	}
}

func BenchmarkReloadCustomOverlayWith100KBlocklist(b *testing.B) {
	ctx := context.Background()
	st, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()

	var sb strings.Builder
	for i := 0; i < 100000; i++ {
		fmt.Fprintf(&sb, "||ad-%d.tracker.invalid^\n", i)
	}
	bl := store.Blocklist{
		Name:    "bench-100k",
		URL:     "https://example.invalid/100k.txt",
		Format:  "adblock",
		Enabled: true,
		Content: sb.String(),
	}
	if err := st.CreateBlocklist(ctx, &bl); err != nil {
		b.Fatal(err)
	}
	rule := store.FilterRule{Action: "allow", Pattern: "data-detect.nie.easebar.com", MatchType: "exact", Enabled: true}
	if err := st.CreateFilterRule(ctx, &rule); err != nil {
		b.Fatal(err)
	}

	eng := New(config.FilterConfig{Enabled: true, BlockMode: "zero_ip"}, st, nil)
	if err := eng.Reload(ctx); err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if err := eng.ReloadCustomOverlay(ctx); err != nil {
			b.Fatal(err)
		}
	}
}
