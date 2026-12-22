package authority

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/config"
	"github.com/vortex-dns/vortex/internal/store"
)

func TestAuthorityRecordsWildcardViewsAndDNSSEC(t *testing.T) {
	st, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	cfg := config.Default().Authority
	cfg.DNSSECEnabled = true
	cfg.Views = []config.ViewConfig{
		{Name: "internal", CIDRs: []string{"10.0.0.0/8"}},
	}

	eng := New(cfg, st, nil)
	ctx := context.Background()

	// Default (external) zone with DNSSEC enabled
	extZone := &store.Zone{
		Name:          "vortex.test.",
		Type:          "primary",
		View:          "",
		PrimaryNS:     "ns1.vortex.test.",
		AdminEmail:    "admin.vortex.test.",
		DNSSECEnabled: true,
	}
	if err := st.CreateZone(ctx, extZone); err != nil {
		t.Fatal(err)
	}
	recs := []store.Record{
		{ZoneID: extZone.ID, Name: "vortex.test.", Type: "A", TTL: 300, Value: "203.0.113.10"},
		{ZoneID: extZone.ID, Name: "vortex.test.", Type: "AAAA", TTL: 300, Value: "2001:db8::10"},
		{ZoneID: extZone.ID, Name: "vortex.test.", Type: "MX", TTL: 300, Priority: 10, Value: "mail.vortex.test."},
		{ZoneID: extZone.ID, Name: "vortex.test.", Type: "TXT", TTL: 300, Value: "v=spf1 -all"},
		{ZoneID: extZone.ID, Name: "vortex.test.", Type: "CAA", TTL: 300, Value: `0 issue "letsencrypt.org"`},
		{ZoneID: extZone.ID, Name: "_http._tcp.vortex.test.", Type: "SRV", TTL: 300, Priority: 10, Weight: 5, Port: 80, Value: "web.vortex.test."},
		{ZoneID: extZone.ID, Name: "*.apps.vortex.test.", Type: "A", TTL: 120, Value: "203.0.113.50"},
		{ZoneID: extZone.ID, Name: "alias.vortex.test.", Type: "CNAME", TTL: 120, Value: "vortex.test."},
	}
	for i := range recs {
		if err := st.CreateRecord(ctx, &recs[i]); err != nil {
			t.Fatal(err)
		}
	}

	// Internal split-horizon view zone
	intZone := &store.Zone{
		Name:       "vortex.test.",
		Type:       "primary",
		View:       "internal",
		PrimaryNS:  "ns1.vortex.test.",
		AdminEmail: "admin.vortex.test.",
	}
	if err := st.CreateZone(ctx, intZone); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateRecord(ctx, &store.Record{
		ZoneID: intZone.ID, Name: "vortex.test.", Type: "A", TTL: 60, Value: "10.0.0.10",
	}); err != nil {
		t.Fatal(err)
	}

	if err := eng.Reload(ctx); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	// 1. Split-horizon internal client sees 10.0.0.10
	req := new(dns.Msg)
	req.SetQuestion("vortex.test.", dns.TypeA)
	resp, ok := eng.Lookup(req, netip.MustParseAddr("10.1.2.3"))
	if !ok || len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != "10.0.0.10" {
		t.Fatalf("internal split-horizon mismatch: ok=%v resp=%v", ok, resp)
	}

	// 2. External client with DO bit gets 203.0.113.10 + valid ECDSA P-256 RRSIG
	reqDO := new(dns.Msg)
	reqDO.SetQuestion("vortex.test.", dns.TypeA)
	reqDO.SetEdns0(1232, true)
	resp, ok = eng.Lookup(reqDO, netip.MustParseAddr("198.51.100.5"))
	if !ok || len(resp.Answer) < 2 {
		t.Fatalf("expected signed answer (A + RRSIG), got %v", resp)
	}
	var aRR []dns.RR
	var rrsig *dns.RRSIG
	for _, rr := range resp.Answer {
		switch v := rr.(type) {
		case *dns.A:
			aRR = append(aRR, v)
		case *dns.RRSIG:
			rrsig = v
		}
	}
	if rrsig == nil {
		t.Fatal("missing RRSIG in DO response")
	}

	// Verify cryptographic RRSIG against the zone's ZSK DNSKEY!
	reqKey := new(dns.Msg)
	reqKey.SetQuestion("vortex.test.", dns.TypeDNSKEY)
	keyResp, _ := eng.Lookup(reqKey, netip.MustParseAddr("198.51.100.5"))
	verified := false
	for _, rr := range keyResp.Answer {
		if dk, ok := rr.(*dns.DNSKEY); ok && dk.KeyTag() == rrsig.KeyTag {
			if err := rrsig.Verify(dk, aRR); err == nil {
				verified = true
			}
		}
	}
	if !verified {
		t.Fatal("RRSIG cryptographic verification against zone DNSKEY failed")
	}

	// 3. Wildcard record match
	reqWild := new(dns.Msg)
	reqWild.SetQuestion("chat.apps.vortex.test.", dns.TypeA)
	respWild, ok := eng.Lookup(reqWild, netip.MustParseAddr("198.51.100.5"))
	if !ok || len(respWild.Answer) != 1 || respWild.Answer[0].Header().Name != "chat.apps.vortex.test." {
		t.Fatalf("wildcard mismatch: %v", respWild)
	}

	// 4. CNAME chasing in-zone
	reqCN := new(dns.Msg)
	reqCN.SetQuestion("alias.vortex.test.", dns.TypeA)
	respCN, ok := eng.Lookup(reqCN, netip.MustParseAddr("198.51.100.5"))
	if !ok || len(respCN.Answer) != 2 {
		t.Fatalf("expected CNAME + A answer, got %v", respCN)
	}

	// 5. NXDOMAIN with NSEC
	reqNX := new(dns.Msg)
	reqNX.SetQuestion("missing.vortex.test.", dns.TypeA)
	reqNX.SetEdns0(1232, true)
	respNX, ok := eng.Lookup(reqNX, netip.MustParseAddr("198.51.100.5"))
	if !ok || respNX.Rcode != dns.RcodeNameError || len(respNX.Ns) < 3 {
		t.Fatalf("expected signed NXDOMAIN with SOA + NSEC, got %v", respNX)
	}
}

func TestBINDImportExport(t *testing.T) {
	st, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	eng := New(config.Default().Authority, st, nil)
	ctx := context.Background()

	zoneFile := `
$ORIGIN lab.local.
$TTL 300
@ IN SOA ns1.lab.local. admin.lab.local. 2026010101 3600 600 604800 300
@ IN NS ns1.lab.local.
ns1 IN A 192.168.1.2
app IN A 192.168.1.10
www IN CNAME app.lab.local.
`
	z, count, err := eng.ImportBIND(ctx, "lab.local.", "", strings.NewReader(zoneFile))
	if err != nil {
		t.Fatalf("ImportBIND: %v", err)
	}
	if count != 4 {
		t.Fatalf("expected 4 records imported, got %d", count)
	}
	exported, err := eng.ExportBIND(ctx, z.ID)
	if err != nil {
		t.Fatalf("ExportBIND: %v", err)
	}
	if !strings.Contains(exported, "192.168.1.10") || !strings.Contains(exported, "SOA") {
		t.Fatalf("unexpected exported BIND content:\n%s", exported)
	}
}
