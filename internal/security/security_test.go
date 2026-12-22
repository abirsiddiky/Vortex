package security

import (
	"net"
	"net/netip"
	"testing"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/config"
)

func TestACLRateLimitRRLAndRebinding(t *testing.T) {
	cfg := config.Default().Security
	cfg.AllowCIDRs = []string{"10.0.0.0/8"}
	cfg.DenyCIDRs = []string{"10.0.0.99/32"}
	cfg.RateLimitQPS = 10
	cfg.RateLimitBurst = 3
	cfg.RRLEnabled = true
	cfg.RRLResponsesPerSec = 2
	cfg.RRLSlip = 2
	cfg.DNSRebindingProtection = true

	g := New(cfg)

	if !g.CheckACL(netip.MustParseAddr("10.0.0.1")) {
		t.Fatal("10.0.0.1 should be allowed")
	}
	if g.CheckACL(netip.MustParseAddr("10.0.0.99")) {
		t.Fatal("10.0.0.99 should be denied")
	}
	if g.CheckACL(netip.MustParseAddr("192.168.1.1")) {
		t.Fatal("192.168.1.1 should be rejected by allow_cidrs")
	}

	// Token bucket burst = 3
	client := netip.MustParseAddr("10.0.0.5")
	for i := 0; i < 3; i++ {
		if !g.AllowQuery(client) {
			t.Fatalf("burst query %d should pass", i)
		}
	}
	if g.AllowQuery(client) {
		t.Fatal("4th immediate query should be rate limited")
	}

	// RRL: first 2 pass, 3rd drops, 4th truncates (slip=2)
	if g.CheckRRL(client, "amp.example.com.", dns.RcodeSuccess) != RRLPass {
		t.Fatal("expected pass 1")
	}
	if g.CheckRRL(client, "amp.example.com.", dns.RcodeSuccess) != RRLPass {
		t.Fatal("expected pass 2")
	}
	if g.CheckRRL(client, "amp.example.com.", dns.RcodeSuccess) != RRLDrop {
		t.Fatal("expected drop 3")
	}
	if g.CheckRRL(client, "amp.example.com.", dns.RcodeSuccess) != RRLTruncate {
		t.Fatal("expected truncate (slip) 4")
	}

	// DNS rebinding check
	msg := new(dns.Msg)
	msg.SetQuestion("evil.com.", dns.TypeA)
	msg.Answer = append(msg.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: "evil.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
		A:   net.ParseIP("192.168.1.1"),
	})
	if !g.IsDNSRebinding("evil.com.", msg) {
		t.Fatal("expected DNS rebinding detection for evil.com -> 192.168.1.1")
	}
	if g.IsDNSRebinding("router.home.arpa.", msg) {
		t.Fatal("home.arpa should be exempt from rebinding protection")
	}
}
