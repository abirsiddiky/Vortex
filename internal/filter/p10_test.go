package filter

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/config"
	"github.com/vortex-dns/vortex/internal/store"
)

func TestHardenedListIngestionETagSHA256AndCorruptFallback(t *testing.T) {
	st, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	var stage atomic.Int32
	var dialerCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch stage.Load() {
		case 0:
			// Initial valid list with ETag and Last-Modified
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("ETag", `"v1-etag"`)
			w.Header().Set("Last-Modified", "Mon, 02 Jan 2026 00:00:00 GMT")
			_, _ = w.Write([]byte("0.0.0.0 ads.alpha.test\n0.0.0.0 track.alpha.test\n"))
		case 1:
			// Verify conditional request headers and return 304 Not Modified
			if r.Header.Get("If-None-Match") != `"v1-etag"` {
				t.Errorf("expected If-None-Match \"v1-etag\", got %q", r.Header.Get("If-None-Match"))
			}
			if r.Header.Get("If-Modified-Since") != "Mon, 02 Jan 2026 00:00:00 GMT" {
				t.Errorf("expected If-Modified-Since header, got %q", r.Header.Get("If-Modified-Since"))
			}
			w.WriteHeader(http.StatusNotModified)
		case 2:
			// Different ETag, identical body -> SHA-256 skip
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("ETag", `"v2-same-body"`)
			_, _ = w.Write([]byte("0.0.0.0 ads.alpha.test\n0.0.0.0 track.alpha.test\n"))
		case 3:
			// Corrupt HTML error page with 200 OK
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<!DOCTYPE html><html><body>502 Bad Gateway</body></html>"))
		case 4:
			// HTML disguised as text/plain
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("   <!DOCTYPE html><html><body>Cloudflare challenge</body></html>"))
		case 5:
			// Binary NUL blob
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte{0x89, 0x50, 0x4e, 0x47, 0x00, 0x0d, 0x0a})
		case 6:
			// 0-rule comment-only body
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("# empty list\n! nothing here\n"))
		}
	}))
	defer srv.Close()

	bl := &store.Blocklist{
		Name:    "Hardened Test List",
		URL:     srv.URL + "/list.txt",
		Format:  "auto",
		Enabled: true,
	}
	if err := st.CreateBlocklist(ctx, bl); err != nil {
		t.Fatal(err)
	}

	eng := New(config.Default().Filter, st, nil)
	baseDialer := &net.Dialer{}
	eng.SetBootstrapDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialerCalls.Add(1)
		return baseDialer.DialContext(ctx, network, addr)
	})

	// Stage 0: initial download succeeds, stores ETag, LastModified, SHA256, and 2 rules.
	stage.Store(0)
	if err := eng.RefreshBlocklist(ctx, bl.ID); err != nil {
		t.Fatalf("stage 0 refresh failed: %v", err)
	}
	if dialerCalls.Load() == 0 {
		t.Fatal("expected bootstrap dialer to be invoked for blocklist download")
	}
	saved, err := st.GetBlocklist(ctx, bl.ID)
	if err != nil {
		t.Fatal(err)
	}
	if saved.RuleCount != 2 || saved.ETag != `"v1-etag"` || saved.SHA256 == "" {
		t.Fatalf("unexpected saved metadata: ruleCount=%d etag=%q sha256=%q", saved.RuleCount, saved.ETag, saved.SHA256)
	}
	if dec := eng.Check("ads.alpha.test.", netip.MustParseAddr("192.168.1.10")); dec.Action != ActionBlock {
		t.Fatalf("expected ads.alpha.test blocked after stage 0, got %+v", dec)
	}

	// Stage 1: HTTP 304 Not Modified preserves cached rules and content.
	stage.Store(1)
	if err := eng.RefreshBlocklist(ctx, bl.ID); err != nil {
		t.Fatalf("stage 1 (304) refresh failed: %v", err)
	}
	saved, _ = st.GetBlocklist(ctx, bl.ID)
	if saved.RuleCount != 2 || saved.Content == "" {
		t.Fatalf("304 should preserve content & rules, got count=%d", saved.RuleCount)
	}

	// Stage 2: Same SHA-256 body with new ETag updates ETag and preserves rules without error.
	stage.Store(2)
	if err := eng.RefreshBlocklist(ctx, bl.ID); err != nil {
		t.Fatalf("stage 2 (SHA256 unchanged) refresh failed: %v", err)
	}
	saved, _ = st.GetBlocklist(ctx, bl.ID)
	if saved.ETag != `"v2-same-body"` || saved.RuleCount != 2 {
		t.Fatalf("expected updated ETag and preserved RuleCount=2, got etag=%q count=%d", saved.ETag, saved.RuleCount)
	}

	// Stages 3-6: Corrupt HTML, disguised HTML, binary NUL, and 0-rule body MUST fail and keep cached list!
	for _, s := range []int32{3, 4, 5, 6} {
		stage.Store(s)
		err := eng.RefreshBlocklist(ctx, bl.ID)
		if !errors.Is(err, ErrInvalidListPayload) {
			t.Fatalf("stage %d: expected ErrInvalidListPayload, got %v", s, err)
		}
		saved, _ = st.GetBlocklist(ctx, bl.ID)
		if saved.RuleCount != 2 || saved.Content == "" {
			t.Fatalf("stage %d: corrupt payload clobbered cached list! count=%d", s, saved.RuleCount)
		}
		if dec := eng.Check("track.alpha.test.", netip.MustParseAddr("192.168.1.10")); dec.Action != ActionBlock {
			t.Fatalf("stage %d: cached blocklist rule lost after corrupt download", s)
		}
	}
}

func TestAdblockModifiersImportantBadfilterDNSTypeClientRewrite(t *testing.T) {
	st, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	listContent := `
! Normal block + normal allow + $important block + $important allow
||override.example.test^
@@||override.example.test^
||override.example.test^$important
||superallow.example.test^$important
@@||superallow.example.test^$important

! $badfilter cancels a block rule from any list
||cancelled.example.test^
||cancelled.example.test^$badfilter

! $dnstype positive and negated modifiers
||httpsonly.example.test^$dnstype=HTTPS|SVCB
||notxt.example.test^$dnstype=~TXT

! $client IP, CIDR, and ClientID scoping (positive and negated)
||scoped.example.test^$client=192.168.10.0/24|laptop-work
||except-admin.example.test^$client=~192.168.1.1|~admin-phone

! $dnsrewrite modifiers (IP, CNAME, TXT, NXDOMAIN)
||rw-ip.example.test^$dnsrewrite=10.20.30.40
||rw-cname.example.test^$dnsrewrite=NOERROR;CNAME;edge.cdn.test
||rw-txt.example.test^$dnsrewrite=NOERROR;TXT;v=spf1 -all
||rw-nxd.example.test^$dnsrewrite=NXDOMAIN
`
	bl := &store.Blocklist{
		Name:    "Adblock Modifiers",
		URL:     "https://lists.test/mods.txt",
		Format:  "adblock",
		Enabled: true,
		Content: listContent,
	}
	if err := st.CreateBlocklist(ctx, bl); err != nil {
		t.Fatal(err)
	}

	eng := New(config.Default().Filter, st, nil)
	if err := eng.Reload(ctx); err != nil {
		t.Fatal(err)
	}

	ip1 := netip.MustParseAddr("192.168.1.50")

	// 1. $important block overrides normal @@ allow
	if dec := eng.CheckQuery("override.example.test.", dns.TypeA, ip1, ""); dec.Action != ActionBlock || dec.Reason != "important_blocklist" {
		t.Fatalf("expected $important block to override normal allow, got %+v", dec)
	}
	// 2. $important allow overrides $important block
	if dec := eng.CheckQuery("superallow.example.test.", dns.TypeA, ip1, ""); dec.Action != ActionAllow || dec.Reason != "important_allowlist" {
		t.Fatalf("expected $important allow to override $important block, got %+v", dec)
	}
	// 3. $badfilter cancels ||cancelled.example.test^
	if dec := eng.CheckQuery("cancelled.example.test.", dns.TypeA, ip1, ""); dec.Action != ActionAllow {
		t.Fatalf("expected $badfilter to cancel block rule, got %+v", dec)
	}
	// 4. $dnstype=HTTPS|SVCB blocks HTTPS & SVCB, allows A
	if dec := eng.CheckQuery("httpsonly.example.test.", dns.TypeHTTPS, ip1, ""); dec.Action != ActionBlock {
		t.Fatalf("expected HTTPS query blocked, got %+v", dec)
	}
	if dec := eng.CheckQuery("httpsonly.example.test.", dns.TypeA, ip1, ""); dec.Action != ActionAllow {
		t.Fatalf("expected A query allowed under $dnstype=HTTPS|SVCB, got %+v", dec)
	}
	// 5. $dnstype=~TXT blocks A, allows TXT
	if dec := eng.CheckQuery("notxt.example.test.", dns.TypeA, ip1, ""); dec.Action != ActionBlock {
		t.Fatalf("expected A blocked under $dnstype=~TXT, got %+v", dec)
	}
	if dec := eng.CheckQuery("notxt.example.test.", dns.TypeTXT, ip1, ""); dec.Action != ActionAllow {
		t.Fatalf("expected TXT allowed under $dnstype=~TXT, got %+v", dec)
	}
	// 6. $client positive CIDR & ClientID scoping
	if dec := eng.CheckQuery("scoped.example.test.", dns.TypeA, netip.MustParseAddr("192.168.10.7"), ""); dec.Action != ActionBlock {
		t.Fatalf("expected CIDR 192.168.10.7 blocked, got %+v", dec)
	}
	if dec := eng.CheckQuery("scoped.example.test.", dns.TypeA, ip1, "laptop-work"); dec.Action != ActionBlock {
		t.Fatalf("expected ClientID laptop-work blocked, got %+v", dec)
	}
	if dec := eng.CheckQuery("scoped.example.test.", dns.TypeA, ip1, "other-device"); dec.Action != ActionAllow {
		t.Fatalf("expected unmatched client allowed, got %+v", dec)
	}
	// 7. $client negated scoping
	if dec := eng.CheckQuery("except-admin.example.test.", dns.TypeA, netip.MustParseAddr("192.168.1.1"), ""); dec.Action != ActionAllow {
		t.Fatalf("expected excluded IP 192.168.1.1 allowed, got %+v", dec)
	}
	if dec := eng.CheckQuery("except-admin.example.test.", dns.TypeA, ip1, "admin-phone"); dec.Action != ActionAllow {
		t.Fatalf("expected excluded ClientID admin-phone allowed, got %+v", dec)
	}
	if dec := eng.CheckQuery("except-admin.example.test.", dns.TypeA, ip1, "guest"); dec.Action != ActionBlock {
		t.Fatalf("expected non-excluded client blocked, got %+v", dec)
	}

	// 8. $dnsrewrite synthesis (A, CNAME, TXT, NXDOMAIN)
	decIP := eng.CheckQuery("rw-ip.example.test.", dns.TypeA, ip1, "")
	if decIP.Action != ActionRewrite || decIP.RewriteSpec == nil || decIP.RewriteSpec.Value != "10.20.30.40" {
		t.Fatalf("expected IP rewrite decision, got %+v", decIP)
	}
	req := new(dns.Msg)
	req.SetQuestion("rw-ip.example.test.", dns.TypeA)
	resp := eng.BuildBlockResponse(req, decIP)
	if len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != "10.20.30.40" {
		t.Fatalf("expected A=10.20.30.40 answer, got %v", resp.Answer)
	}

	decCN := eng.CheckQuery("rw-cname.example.test.", dns.TypeA, ip1, "")
	reqCN := new(dns.Msg)
	reqCN.SetQuestion("rw-cname.example.test.", dns.TypeA)
	respCN := eng.BuildBlockResponse(reqCN, decCN)
	if len(respCN.Answer) != 1 || respCN.Answer[0].(*dns.CNAME).Target != "edge.cdn.test." {
		t.Fatalf("expected CNAME=edge.cdn.test., got %v", respCN.Answer)
	}

	decTXT := eng.CheckQuery("rw-txt.example.test.", dns.TypeTXT, ip1, "")
	reqTXT := new(dns.Msg)
	reqTXT.SetQuestion("rw-txt.example.test.", dns.TypeTXT)
	respTXT := eng.BuildBlockResponse(reqTXT, decTXT)
	if len(respTXT.Answer) != 1 || respTXT.Answer[0].(*dns.TXT).Txt[0] != "v=spf1 -all" {
		t.Fatalf("expected TXT rewrite answer, got %v", respTXT.Answer)
	}

	decNXD := eng.CheckQuery("rw-nxd.example.test.", dns.TypeA, ip1, "")
	reqNXD := new(dns.Msg)
	reqNXD.SetQuestion("rw-nxd.example.test.", dns.TypeA)
	respNXD := eng.BuildBlockResponse(reqNXD, decNXD)
	if respNXD.Rcode != dns.RcodeNameError {
		t.Fatalf("expected NXDOMAIN from $dnsrewrite=NXDOMAIN, got %s", dns.RcodeToString[respNXD.Rcode])
	}
}

func TestLightweightDNSRewritesAndLoopGuard(t *testing.T) {
	st, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	rewrites := []store.DNSRewrite{
		{Domain: "*.lab.local", Answer: "10.0.0.5", Enabled: true},
		{Domain: "app.lab.local", Answer: "10.0.0.50", Enabled: true},
		{Domain: "alias1.lab.local", Answer: "alias2.lab.local", Enabled: true},
		{Domain: "alias2.lab.local", Answer: "10.0.0.99", Enabled: true},
		{Domain: "loop1.lab.local", Answer: "loop2.lab.local", Enabled: true},
		{Domain: "loop2.lab.local", Answer: "loop1.lab.local", Enabled: true},
		{Domain: "disabled.lab.local", Answer: "10.0.0.88", Enabled: false},
	}
	for i := range rewrites {
		if err := st.CreateDNSRewrite(ctx, &rewrites[i]); err != nil {
			t.Fatal(err)
		}
	}

	eng := New(config.Default().Filter, st, nil)
	if err := eng.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	client := netip.MustParseAddr("192.168.1.25")

	// Exact beats wildcard
	decExact := eng.CheckQuery("app.lab.local.", dns.TypeA, client, "")
	if decExact.Action != ActionRewrite || decExact.RewriteSpec.Value != "10.0.0.50" || decExact.RuleSource != "rewrite" {
		t.Fatalf("expected exact rewrite 10.0.0.50, got %+v", decExact)
	}
	// Wildcard matches arbitrary subdomain
	decWild := eng.CheckQuery("db.prod.lab.local.", dns.TypeA, client, "")
	if decWild.Action != ActionRewrite || decWild.RewriteSpec.Value != "10.0.0.5" {
		t.Fatalf("expected wildcard rewrite 10.0.0.5, got %+v", decWild)
	}
	// Chained local rewrite resolves through to final IP
	decChain := eng.CheckQuery("alias1.lab.local.", dns.TypeA, client, "")
	if decChain.Action != ActionRewrite || decChain.RewriteSpec.Value != "10.0.0.99" {
		t.Fatalf("expected chained rewrite 10.0.0.99, got %+v", decChain)
	}
	// Mutual CNAME loop is broken cleanly without infinite recursion
	decLoop := eng.CheckQuery("loop1.lab.local.", dns.TypeA, client, "")
	if decLoop.Action != ActionAllow {
		t.Fatalf("expected CNAME rewrite loop to break safely to ActionAllow, got %+v", decLoop)
	}
	// Disabled rewrite does not match exact (falls through to wildcard *.lab.local -> 10.0.0.5)
	decDis := eng.CheckQuery("disabled.lab.local.", dns.TypeA, client, "")
	if decDis.Action != ActionRewrite || decDis.RewriteSpec.Value != "10.0.0.5" {
		t.Fatalf("expected disabled exact rewrite to be skipped, got %+v", decDis)
	}
}

func TestHTTPSRecordSVCBHintFiltering(t *testing.T) {
	cfg := config.Default().Filter
	cfg.CNAMECloaking = true
	eng := New(cfg, nil, nil)
	eng.LoadInMemory(
		[]string{"blocked-target.cdn.test", "198.51.100.77", "2001:db8::77"},
		nil,
		nil,
		nil,
	)
	client := netip.MustParseAddr("192.168.1.40")

	// 1. HTTPS record with blocked TargetName
	msgTarget := new(dns.Msg)
	msgTarget.SetQuestion("app.example.com.", dns.TypeHTTPS)
	msgTarget.Answer = append(msgTarget.Answer, &dns.HTTPS{
		SVCB: dns.SVCB{
			Hdr:      dns.RR_Header{Name: "app.example.com.", Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 60},
			Priority: 1,
			Target:   "edge.blocked-target.cdn.test.",
		},
	})
	if dec := eng.CheckCNAMECloaking(msgTarget, client); dec.Action != ActionBlock {
		t.Fatalf("expected HTTPS TargetName block, got %+v", dec)
	}

	// 2. HTTPS record with unspecified ipv4hint (0.0.0.0)
	msgZeroV4 := new(dns.Msg)
	msgZeroV4.SetQuestion("app.example.com.", dns.TypeHTTPS)
	msgZeroV4.Answer = append(msgZeroV4.Answer, &dns.HTTPS{
		SVCB: dns.SVCB{
			Hdr:      dns.RR_Header{Name: "app.example.com.", Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 60},
			Priority: 1,
			Target:   ".",
			Value:    []dns.SVCBKeyValue{&dns.SVCBIPv4Hint{Hint: []net.IP{net.IPv4zero}}},
		},
	})
	if dec := eng.CheckCNAMECloaking(msgZeroV4, client); dec.Action != ActionBlock || dec.Reason != "https_hint:unspecified_ipv4" {
		t.Fatalf("expected unspecified ipv4hint block, got %+v", dec)
	}

	// 3. HTTPS record with blocked IPv4 hint
	msgBlockedV4 := new(dns.Msg)
	msgBlockedV4.SetQuestion("app.example.com.", dns.TypeHTTPS)
	msgBlockedV4.Answer = append(msgBlockedV4.Answer, &dns.HTTPS{
		SVCB: dns.SVCB{
			Hdr:      dns.RR_Header{Name: "app.example.com.", Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 60},
			Priority: 1,
			Target:   ".",
			Value:    []dns.SVCBKeyValue{&dns.SVCBIPv4Hint{Hint: []net.IP{net.ParseIP("198.51.100.77")}}},
		},
	})
	if dec := eng.CheckCNAMECloaking(msgBlockedV4, client); dec.Action != ActionBlock {
		t.Fatalf("expected blocked ipv4hint to be blocked, got %+v", dec)
	}

	// 4. HTTPS record with blocked IPv6 hint
	msgBlockedV6 := new(dns.Msg)
	msgBlockedV6.SetQuestion("app.example.com.", dns.TypeHTTPS)
	msgBlockedV6.Answer = append(msgBlockedV6.Answer, &dns.HTTPS{
		SVCB: dns.SVCB{
			Hdr:      dns.RR_Header{Name: "app.example.com.", Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 60},
			Priority: 1,
			Target:   ".",
			Value:    []dns.SVCBKeyValue{&dns.SVCBIPv6Hint{Hint: []net.IP{net.ParseIP("2001:db8::77")}}},
		},
	})
	if dec := eng.CheckCNAMECloaking(msgBlockedV6, client); dec.Action != ActionBlock {
		t.Fatalf("expected blocked ipv6hint to be blocked, got %+v", dec)
	}

	// 5. Clean HTTPS record with allowed IPv4/IPv6 hints passes
	msgClean := new(dns.Msg)
	msgClean.SetQuestion("clean.example.com.", dns.TypeHTTPS)
	msgClean.Answer = append(msgClean.Answer, &dns.HTTPS{
		SVCB: dns.SVCB{
			Hdr:      dns.RR_Header{Name: "clean.example.com.", Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 60},
			Priority: 1,
			Target:   ".",
			Value: []dns.SVCBKeyValue{
				&dns.SVCBIPv4Hint{Hint: []net.IP{net.ParseIP("93.184.216.34")}},
				&dns.SVCBIPv6Hint{Hint: []net.IP{net.ParseIP("2606:2800:220:1:248:1893:25c8:1946")}},
			},
		},
	})
	if dec := eng.CheckCNAMECloaking(msgClean, client); dec.Action != ActionAllow {
		t.Fatalf("expected clean HTTPS record allowed, got %+v", dec)
	}
}

func BenchmarkFilterCheck100KWithP10RewritesAndModifiers(b *testing.B) {
	st, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	// Seed 100K domains + $important + $dnstype + lightweight DNS rewrite.
	var sb []byte
	for i := 0; i < 100000; i++ {
		sb = append(sb, fmt.Sprintf("ad%d.tracker%d.example.net\n", i, i%1000)...)
	}
	sb = append(sb, "||override.example.test^$important\n||httpsonly.example.test^$dnstype=HTTPS\n"...)
	bl := &store.Blocklist{Name: "Bench100K", URL: "https://bench.test/100k.txt", Format: "auto", Enabled: true, Content: string(sb)}
	if err := st.CreateBlocklist(ctx, bl); err != nil {
		b.Fatal(err)
	}
	_ = st.CreateDNSRewrite(ctx, &store.DNSRewrite{Domain: "nas.home.lan", Answer: "192.168.1.200", Enabled: true})

	eng := New(config.Default().Filter, st, nil)
	if err := eng.Reload(ctx); err != nil {
		b.Fatal(err)
	}
	client := netip.MustParseAddr("10.0.0.5")

	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = eng.CheckQuery("sub.ad42.tracker42.example.net.", dns.TypeA, client, "")
	}
}
