package filter

import (
	"context"
	"net/netip"
	"testing"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/config"
	"github.com/vortex-dns/vortex/internal/store"
)

func TestBlocklistCatalogIntegrity(t *testing.T) {
	cat := BlocklistCatalog()
	if len(cat) < 10 {
		t.Fatalf("expected at least 10 curated blocklists, got %d", len(cat))
	}
	seenID := map[string]bool{}
	seenURL := map[string]bool{}
	for _, entry := range cat {
		if entry.ID == "" || entry.Name == "" || entry.URL == "" {
			t.Fatalf("incomplete catalog entry: %+v", entry)
		}
		if seenID[entry.ID] {
			t.Fatalf("duplicate catalog id %q", entry.ID)
		}
		if seenURL[entry.URL] {
			t.Fatalf("duplicate catalog url %q", entry.URL)
		}
		seenID[entry.ID] = true
		seenURL[entry.URL] = true
		if _, ok := FindCatalogEntry(entry.ID); !ok {
			t.Fatalf("FindCatalogEntry(%q) failed", entry.ID)
		}
	}
}

func TestGlobalAndPerClientBlockedServices(t *testing.T) {
	st, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	// Create a client policy for a kid's tablet blocking Roblox + YouTube.
	kid := &store.ClientPolicy{
		Name:             "Kids Tablet",
		Identifier:       "192.168.1.50/32",
		FilteringEnabled: true,
		BlockedServices:  []string{"roblox", "youtube"},
	}
	if err := st.CreateClientPolicy(ctx, kid); err != nil {
		t.Fatal(err)
	}
	// Custom allow rule overriding a single blocked-service domain (youtube-nocookie.com).
	allowRule := &store.FilterRule{
		Action:    "allow",
		Pattern:   "youtube-nocookie.com",
		MatchType: "wildcard",
		Enabled:   true,
	}
	if err := st.CreateFilterRule(ctx, allowRule); err != nil {
		t.Fatal(err)
	}

	eng := New(config.Default().Filter, st, nil)
	if err := eng.Reload(ctx); err != nil {
		t.Fatal(err)
	}

	// Enable global blocking of TikTok and Discord.
	if err := eng.SetBlockedServices(ctx, []string{"tiktok", "discord", "unknown_ignored"}); err != nil {
		t.Fatal(err)
	}
	got := eng.BlockedServices()
	if len(got) != 2 {
		t.Fatalf("expected 2 normalized blocked services, got %v", got)
	}

	adultIP := netip.MustParseAddr("192.168.1.10")
	kidIP := netip.MustParseAddr("192.168.1.50")

	// 1. Global service block applies to unassigned clients (both CheckQuery and zero-alloc IsAllowedBytes).
	if dec := eng.CheckQuery("www.tiktok.com.", dns.TypeA, adultIP, ""); dec.Action != ActionBlock || dec.Reason != "service:tiktok" || dec.RuleSource != "service" {
		t.Fatalf("expected global tiktok block, got %+v", dec)
	}
	if eng.IsAllowedBytes([]byte("cdn.discordapp.com."), adultIP) {
		t.Fatal("expected IsAllowedBytes fast path to reject discordapp.com.")
	}

	// 2. Unassigned client can still reach Roblox and YouTube.
	if dec := eng.CheckQuery("www.roblox.com.", dns.TypeA, adultIP, ""); dec.Action != ActionAllow {
		t.Fatalf("expected roblox allowed for adult client, got %+v", dec)
	}
	if !eng.IsAllowedBytes([]byte("www.youtube.com."), adultIP) {
		t.Fatal("expected youtube allowed for adult client on fast path")
	}

	// 3. Kid's tablet is blocked from Roblox, YouTube, AND global TikTok!
	if dec := eng.CheckQuery("www.roblox.com.", dns.TypeA, kidIP, ""); dec.Action != ActionBlock || dec.Reason != "service:roblox" {
		t.Fatalf("expected per-client roblox block for kid, got %+v", dec)
	}
	if dec := eng.CheckQuery("m.youtube.com.", dns.TypeA, kidIP, ""); dec.Action != ActionBlock || dec.Reason != "service:youtube" {
		t.Fatalf("expected per-client youtube block for kid, got %+v", dec)
	}
	if dec := eng.CheckQuery("v16.tiktokv.com.", dns.TypeA, kidIP, ""); dec.Action != ActionBlock || dec.Reason != "service:tiktok" {
		t.Fatalf("expected global tiktok block for kid too, got %+v", dec)
	}
	if eng.IsAllowedBytes([]byte("www.roblox.com."), kidIP) {
		t.Fatal("expected IsAllowedBytes fast path to block roblox for kid")
	}

	// 4. Explicit allowlist rule overrides blocked service!
	if dec := eng.CheckQuery("www.youtube-nocookie.com.", dns.TypeA, kidIP, ""); dec.Action != ActionAllow {
		t.Fatalf("expected custom allow rule to override blocked service, got %+v", dec)
	}

	// 5. Unblocking all global services restores TikTok immediately.
	if err := eng.SetBlockedServices(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if dec := eng.CheckQuery("www.tiktok.com.", dns.TypeA, adultIP, ""); dec.Action != ActionAllow {
		t.Fatalf("expected tiktok allowed after clearing blocked services, got %+v", dec)
	}
}
