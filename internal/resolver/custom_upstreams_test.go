package resolver

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/config"
)

func buildTestDoHStamp(addr, host, path string) string {
	var buf []byte
	buf = append(buf, 0x02) // DoH
	var props [8]byte
	binary.LittleEndian.PutUint64(props[:], 0x07)
	buf = append(buf, props[:]...)
	buf = append(buf, byte(len(addr)))
	buf = append(buf, []byte(addr)...)
	buf = append(buf, 0x00) // empty hashes VLP
	buf = append(buf, byte(len(host)))
	buf = append(buf, []byte(host)...)
	buf = append(buf, byte(len(path)))
	buf = append(buf, []byte(path)...)
	return "sdns://" + base64.RawURLEncoding.EncodeToString(buf)
}

func TestParseUpstreamAddressAllFormats(t *testing.T) {
	dohStamp := buildTestDoHStamp("1.1.1.1", "cloudflare-dns.com", "/dns-query")

	cases := []struct {
		raw       string
		wantProto string
		wantHost  string
		wantPort  string
		wantDoms  int
		wantDef   bool
	}{
		{"1.1.1.1", "udp", "1.1.1.1", "53", 0, false},
		{"10.0.0.1:5353", "udp", "10.0.0.1", "5353", 0, false},
		{"2606:4700:4700::1111", "udp", "2606:4700:4700::1111", "53", 0, false},
		{"[2606:4700:4700::1111]:5353", "udp", "2606:4700:4700::1111", "5353", 0, false},
		{"udp://9.9.9.9:53", "udp", "9.9.9.9", "53", 0, false},
		{"tcp://8.8.8.8", "tcp", "8.8.8.8", "53", 0, false},
		{"tls://dns.quad9.net", "dot", "dns.quad9.net", "853", 0, false},
		{"https://dns.google", "doh", "dns.google", "443", 0, false},
		{"https://dns.google/dns-query", "doh", "dns.google", "443", 0, false},
		{"h3://dns.google/dns-query", "h3", "dns.google", "443", 0, false},
		{"quic://dns.adguard-dns.com", "doq", "dns.adguard-dns.com", "853", 0, false},
		{dohStamp, "doh", "cloudflare-dns.com", "443", 0, false},
		{"[/example.com/]10.0.0.1", "udp", "10.0.0.1", "53", 1, false},
		{"[/lan/local/]192.168.1.1", "udp", "192.168.1.1", "53", 2, false},
		{"[/example.com/]#", "default", "", "", 1, true},
	}

	for _, tc := range cases {
		p, err := ParseUpstreamAddress(tc.raw)
		if err != nil {
			t.Fatalf("ParseUpstreamAddress(%q) failed: %v", tc.raw, err)
		}
		if p.Protocol != tc.wantProto || p.Host != tc.wantHost || p.Port != tc.wantPort || len(p.Domains) != tc.wantDoms || p.IsDefaultRef != tc.wantDef {
			t.Fatalf("ParseUpstreamAddress(%q) = %+v, want proto=%s host=%s port=%s doms=%d def=%v",
				tc.raw, p, tc.wantProto, tc.wantHost, tc.wantPort, tc.wantDoms, tc.wantDef)
		}
	}

	// Verify invalid addresses return clear errors.
	for _, bad := range []string{"", "ftp://1.1.1.1", "[/broken.com]1.1.1.1", "sdns://!!!not-base64", "1.1.1.1:99999"} {
		if _, err := ParseUpstreamAddress(bad); err == nil {
			t.Fatalf("expected ParseUpstreamAddress(%q) to fail", bad)
		}
	}
}

func TestAdGuardDomainScopeAndDefaultHashOverride(t *testing.T) {
	defaultAddr := startMockUDPServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(r)
		resp.Answer = append(resp.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("1.1.1.10"),
		})
		_ = w.WriteMsg(resp)
	})
	lanAddr := startMockUDPServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(r)
		resp.Answer = append(resp.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("192.168.1.50"),
		})
		_ = w.WriteMsg(resp)
	})

	cfg := config.Default().Resolver
	cfg.Mode = "forward"
	cfg.Strategy = "failover"
	cfg.DNSSECValidate = false
	cfg.Use0x20 = false
	cfg.Upstreams = []config.UpstreamConfig{
		{ID: "def", Name: "Default", Address: defaultAddr},
		{ID: "lan", Name: "LAN", Address: "[/lan/local/]" + lanAddr},
		{ID: "pub", Name: "Public Local Override", Address: "[/public.local/]#"},
	}

	res, err := New(cfg, nil)
	if err != nil {
		t.Fatalf("new resolver: %v", err)
	}

	checkIP := func(domain, wantIP string) {
		t.Helper()
		q := new(dns.Msg)
		q.SetQuestion(domain, dns.TypeA)
		out, err := res.Resolve(context.Background(), q, netip.MustParseAddr("10.0.0.5"))
		if err != nil || out == nil || len(out.Msg.Answer) == 0 {
			t.Fatalf("resolve %s failed: %v", domain, err)
		}
		got := out.Msg.Answer[0].(*dns.A).A.String()
		if got != wantIP {
			t.Fatalf("resolve %s: got %s, want %s (upstream=%s)", domain, got, wantIP, out.Upstream)
		}
	}

	checkIP("nas.lan.", "192.168.1.50")
	checkIP("printer.local.", "192.168.1.50")
	// Longest-suffix match hits [/public.local/]# -> routes to Default!
	checkIP("app.public.local.", "1.1.1.10")
	checkIP("example.com.", "1.1.1.10")

	// TestUpstream API helper against live mock UDP server.
	testRes := res.TestUpstream(context.Background(), "udp://"+lanAddr)
	if !testRes.OK || testRes.Protocol != "udp" || testRes.ResolvedIP != "192.168.1.50" {
		t.Fatalf("unexpected TestUpstream result: %+v", testRes)
	}
}

func TestUpstreamHotReloadFinishesInFlightQueries(t *testing.T) {
	slowAddr := startMockUDPServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(120 * time.Millisecond)
		resp := new(dns.Msg)
		resp.SetReply(r)
		resp.Answer = append(resp.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("10.1.1.1"),
		})
		_ = w.WriteMsg(resp)
	})
	newAddr := startMockUDPServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(r)
		resp.Answer = append(resp.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("10.2.2.2"),
		})
		_ = w.WriteMsg(resp)
	})

	cfg := config.Default().Resolver
	cfg.Mode = "forward"
	cfg.DNSSECValidate = false
	cfg.Use0x20 = false
	cfg.Upstreams = []config.UpstreamConfig{{ID: "u1", Name: "Old", Address: slowAddr}}

	res, err := New(cfg, nil)
	if err != nil {
		t.Fatalf("new resolver: %v", err)
	}

	done := make(chan string, 1)
	go func() {
		q := new(dns.Msg)
		q.SetQuestion("inflight.test.", dns.TypeA)
		out, err := res.Resolve(context.Background(), q, netip.MustParseAddr("10.0.0.1"))
		if err != nil || out == nil || len(out.Msg.Answer) == 0 {
			done <- "ERR"
			return
		}
		done <- out.Msg.Answer[0].(*dns.A).A.String()
	}()

	time.Sleep(25 * time.Millisecond)
	cfg.Upstreams = []config.UpstreamConfig{{ID: "u2", Name: "New", Address: newAddr}}
	if err := res.UpdateConfig(cfg); err != nil {
		t.Fatalf("hot reload failed: %v", err)
	}

	if got := <-done; got != "10.1.1.1" {
		t.Fatalf("in-flight query failed across hot-reload: got %q", got)
	}

	q2 := new(dns.Msg)
	q2.SetQuestion("after.test.", dns.TypeA)
	out2, err := res.Resolve(context.Background(), q2, netip.MustParseAddr("10.0.0.1"))
	if err != nil || out2 == nil || out2.Msg.Answer[0].(*dns.A).A.String() != "10.2.2.2" {
		t.Fatalf("new query did not route to reloaded upstream: err=%v out=%+v", err, out2)
	}
}
