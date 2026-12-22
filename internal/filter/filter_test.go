package filter

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/config"
)

func TestDomainSetSuffixAndExact(t *testing.T) {
	ds := NewDomainSet(16)
	ds.Add("doubleclick.net")
	ds.Add("*.track.example.com")

	if ok, m := ds.MatchSuffix("ad.doubleclick.net."); !ok || m != "doubleclick.net" {
		t.Fatalf("expected suffix match on doubleclick.net, got ok=%v m=%q", ok, m)
	}
	if ok, _ := ds.MatchSuffix("sub.track.example.com."); !ok {
		t.Fatal("expected wildcard suffix match")
	}
	if ok, _ := ds.MatchSuffix("notdoubleclick.net."); ok {
		t.Fatal("should not match partial label suffix")
	}
	if !ds.MatchExact("doubleclick.net.") {
		t.Fatal("expected exact match")
	}
	if ds.MatchExact("ad.doubleclick.net.") {
		t.Fatal("exact match should not match subdomain")
	}
}

func TestParseListFormats(t *testing.T) {
	raw := `
# Hosts format
0.0.0.0 ads.example.com
127.0.0.1 tracker.example.org # inline comment
0.0.0.0 localhost

! Adblock format
||telemetry.vendor.io^
@@||allow.vendor.io^
/^ad[0-9]+\.cdn\.net$/
example.com##.banner
`
	parsed := ParseList(strings.NewReader(raw), "auto")
	if len(parsed.BlockDomains) != 3 {
		t.Fatalf("expected 3 block domains, got %v", parsed.BlockDomains)
	}
	if len(parsed.AllowDomains) != 1 || parsed.AllowDomains[0] != "allow.vendor.io" {
		t.Fatalf("expected allow.vendor.io, got %v", parsed.AllowDomains)
	}
	if len(parsed.BlockRegex) != 1 {
		t.Fatalf("expected 1 regex, got %v", parsed.BlockRegex)
	}
}

func TestFilterPriorityCNAMEAndSafeSearch(t *testing.T) {
	cfg := config.Default().Filter
	cfg.SafeSearch = true
	cfg.CNAMECloaking = true
	cfg.ParentalCategories = []string{"gambling"}

	eng := New(cfg, nil, nil)
	eng.LoadInMemory(
		[]string{"ads.example.com", "cloaked-tracker.net"},
		[]string{"ok.ads.example.com"},
		[]string{`^metric-\d+\.bad\.org`},
		nil,
	)

	client := netip.MustParseAddr("192.168.1.50")

	if d := eng.Check("sub.ads.example.com.", client); d.Action != ActionBlock {
		t.Fatalf("expected block for sub.ads.example.com, got %+v", d)
	}
	// Allowlist beats blocklist
	if d := eng.Check("ok.ads.example.com.", client); d.Action != ActionAllow {
		t.Fatalf("allowlist must win over blocklist, got %+v", d)
	}
	// Regex block
	if d := eng.Check("metric-42.bad.org.", client); d.Action != ActionBlock {
		t.Fatalf("expected regex block, got %+v", d)
	}
	// Safe search rewrite
	if d := eng.Check("www.google.com.", client); d.Action != ActionSafeSearch || d.RewriteTo != "forcesafesearch.google.com." {
		t.Fatalf("expected safe search rewrite, got %+v", d)
	}
	// Parental control
	if d := eng.Check("www.bet365.com.", client); d.Action != ActionBlock {
		t.Fatalf("expected parental block, got %+v", d)
	}
	// CNAME cloaking check
	resp := new(dns.Msg)
	resp.SetQuestion("firstparty.shop.com.", dns.TypeA)
	resp.Answer = append(resp.Answer, &dns.CNAME{
		Hdr:    dns.RR_Header{Name: "firstparty.shop.com.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
		Target: "a.cloaked-tracker.net.",
	})
	if d := eng.CheckCNAMECloaking(resp, client); d.Action != ActionBlock {
		t.Fatalf("expected CNAME cloaking block, got %+v", d)
	}
}

func BenchmarkFilterCheck100K(b *testing.B) {
	cfg := config.Default().Filter
	eng := New(cfg, nil, nil)
	domains := make([]string, 100000)
	for i := range domains {
		domains[i] = fmt.Sprintf("ad%d.tracker%d.example.net", i, i%1000)
	}
	eng.LoadInMemory(domains, []string{"safe.example.com"}, nil, nil)
	client := netip.MustParseAddr("10.0.0.5")

	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = eng.Check("sub.ad42.tracker42.example.net.", client)
	}
}
