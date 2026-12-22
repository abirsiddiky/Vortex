package filter

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"testing"

	"github.com/vortex-dns/vortex/internal/config"
	"github.com/vortex-dns/vortex/internal/store"
)

func TestProtectedDefaultGroupAndManyToManyPolicies(t *testing.T) {
	st, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	// 1. Default group 0 exists automatically and cannot be deleted.
	groups, err := st.ListFilterGroups(ctx)
	if err != nil || len(groups) != 1 || groups[0].ID != 0 || groups[0].Name != "Default" {
		t.Fatalf("expected protected Default group 0, got %+v err=%v", groups, err)
	}
	if err := st.DeleteFilterGroup(ctx, 0); !errors.Is(err, store.ErrProtected) {
		t.Fatalf("expected ErrProtected deleting group 0, got %v", err)
	}

	// 2. Create additional filter groups: Kids and Dev.
	kidsGroup := &store.FilterGroup{Name: "Kids", Description: "Strict family group", Enabled: true}
	devGroup := &store.FilterGroup{Name: "Dev", Description: "Developer allowlist overrides", Enabled: true}
	if err := st.CreateFilterGroup(ctx, kidsGroup); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateFilterGroup(ctx, devGroup); err != nil {
		t.Fatal(err)
	}

	// 3. Create blocklists, allowlist subscription, and multi-group custom rule.
	blDefault := &store.Blocklist{
		Name:     "Default Ads",
		URL:      "https://lists.test/default-ads.txt",
		Format:   "domains",
		ListType: "block",
		GroupIDs: []int64{0},
		Enabled:  true,
		Content:  "ads.default.test\nshared.blocked.test\n",
	}
	blKids := &store.Blocklist{
		Name:     "Kids Social Block",
		URL:      "https://lists.test/kids-social.txt",
		Format:   "domains",
		ListType: "block",
		GroupIDs: []int64{kidsGroup.ID},
		Enabled:  true,
		Content:  "social.kids.test\n",
	}
	alDev := &store.Blocklist{
		Name:     "Dev Allowlist Subscription",
		URL:      "https://lists.test/dev-allow.txt",
		Format:   "domains",
		ListType: "allow",
		GroupIDs: []int64{devGroup.ID},
		Enabled:  true,
		Content:  "shared.blocked.test\n",
	}
	for _, bl := range []*store.Blocklist{blDefault, blKids, alDev} {
		if err := st.CreateBlocklist(ctx, bl); err != nil {
			t.Fatal(err)
		}
	}

	// Custom rule shared across BOTH Kids and Dev groups (many-to-many!).
	customRule := &store.FilterRule{
		Action:    "block",
		Pattern:   "corp.blocked.test",
		MatchType: "exact",
		GroupIDs:  []int64{kidsGroup.ID, devGroup.ID},
		Enabled:   true,
	}
	if err := st.CreateFilterRule(ctx, customRule); err != nil {
		t.Fatal(err)
	}

	// 4. Create clients with different many-to-many group assignments.
	for _, cp := range []*store.ClientPolicy{
		{Name: "Kids Tablet", Identifier: "192.168.1.20", GroupIDs: []int64{0, kidsGroup.ID}, FilteringEnabled: true},
		{Name: "Dev Laptop", Identifier: "192.168.1.30", GroupIDs: []int64{0, devGroup.ID}, FilteringEnabled: true},
		{Name: "Kids Only", Identifier: "192.168.1.40", GroupIDs: []int64{kidsGroup.ID}, FilteringEnabled: true},
	} {
		if err := st.CreateClientPolicy(ctx, cp); err != nil {
			t.Fatal(err)
		}
	}

	eng := New(config.Default().Filter, st, nil)
	if err := eng.Reload(ctx); err != nil {
		t.Fatal(err)
	}

	unassigned := netip.MustParseAddr("192.168.1.10")
	kidsIP := netip.MustParseAddr("192.168.1.20")
	devIP := netip.MustParseAddr("192.168.1.30")
	kidsOnlyIP := netip.MustParseAddr("192.168.1.40")

	// Unassigned client -> Default group 0 only, with exact provenance!
	d := eng.Check("sub.ads.default.test.", unassigned)
	if d.Action != ActionBlock || d.RuleSource != "list" || d.RuleID != blDefault.ID {
		t.Fatalf("expected block from blDefault (id=%d), got %+v", blDefault.ID, d)
	}
	if d := eng.Check("social.kids.test.", unassigned); d.Action != ActionAllow {
		t.Fatalf("unassigned client should not inherit Kids group: %+v", d)
	}

	// Kids client (groups [0, Kids]): blocked by Default list, Kids list, AND multi-group custom rule with provenance.
	if d := eng.Check("social.kids.test.", kidsIP); d.Action != ActionBlock || d.RuleSource != "list" || d.RuleID != blKids.ID {
		t.Fatalf("expected Kids blocklist provenance (id=%d), got %+v", blKids.ID, d)
	}
	if d := eng.Check("corp.blocked.test.", kidsIP); d.Action != ActionBlock || d.RuleSource != "rule" || d.RuleID != customRule.ID {
		t.Fatalf("expected custom rule provenance (id=%d), got %+v", customRule.ID, d)
	}

	// Dev client (groups [0, Dev]): allowlist subscription overrides Default group blocklist!
	dAllow := eng.Check("sub.shared.blocked.test.", devIP)
	if dAllow.Action != ActionAllow || dAllow.RuleSource != "list" || dAllow.RuleID != alDev.ID {
		t.Fatalf("expected Dev allowlist subscription (id=%d) to beat Default blocklist, got %+v", alDev.ID, dAllow)
	}
	// Verify zero-alloc wire fast-path agrees with Check!
	if !eng.IsAllowedBytes([]byte("sub.shared.blocked.test."), devIP) {
		t.Fatal("IsAllowedBytes must allow domain covered by Dev allowlist subscription")
	}
	if eng.IsAllowedBytes([]byte("sub.shared.blocked.test."), unassigned) {
		t.Fatal("IsAllowedBytes must block domain for unassigned client")
	}

	// Kids-only client (group [Kids], NOT Default 0): Default blocklist does NOT apply!
	if d := eng.Check("ads.default.test.", kidsOnlyIP); d.Action != ActionAllow {
		t.Fatalf("Kids-only client should not evaluate Default group 0, got %+v", d)
	}
	if d := eng.Check("social.kids.test.", kidsOnlyIP); d.Action != ActionBlock {
		t.Fatalf("Kids-only client must still block Kids list, got %+v", d)
	}

	// Disabling Kids group immediately deactivates its lists & rules on Reload.
	kidsGroup.Enabled = false
	if err := st.UpdateFilterGroup(ctx, kidsGroup); err != nil {
		t.Fatal(err)
	}
	if err := eng.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	if d := eng.Check("social.kids.test.", kidsIP); d.Action != ActionAllow {
		t.Fatalf("disabling Kids group should allow social.kids.test, got %+v", d)
	}
}

func BenchmarkFilterCheck100KWithProvenance(b *testing.B) {
	cfg := config.Default().Filter
	eng := New(cfg, nil, nil)
	s := eng.buildEmptySnapshot(cfg)
	gr := newGroupRules(100000, 64)
	meta := PackProvenance(SourceBlocklist, 42)
	for i := 0; i < 100000; i++ {
		gr.blockSuffix.AddWithMeta(fmt.Sprintf("ad%d.tracker%d.example.net", i, i%1000), meta)
	}
	gr.allowSuffix.AddWithMeta("safe.example.com", PackProvenance(SourceBlocklist, 99))
	s.defaultGroup = gr
	s.groups = map[int64]*groupRules{0: gr}
	eng.snap.Store(s)

	client := netip.MustParseAddr("10.0.0.5")
	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		d := eng.Check("sub.ad42.tracker42.example.net.", client)
		if d.Action != ActionBlock || d.RuleID != 42 {
			b.Fatalf("unexpected decision: %+v", d)
		}
	}
}
