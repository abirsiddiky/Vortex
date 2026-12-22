package authority

import (
	"context"
	"net/netip"
	"testing"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/config"
	"github.com/vortex-dns/vortex/internal/store"
)

func TestRFC6303AndRFC6761LocalSpecialZones(t *testing.T) {
	st, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	eng := New(config.Default().Authority, st, nil)
	if err := eng.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	client := netip.MustParseAddr("192.168.1.50")

	// 1. localhost. & *.localhost. -> 127.0.0.1 / ::1
	for _, name := range []string{"localhost.", "dev.localhost."} {
		reqA := new(dns.Msg)
		reqA.SetQuestion(name, dns.TypeA)
		resp, ok := eng.Lookup(reqA, client)
		if !ok || !resp.Authoritative || len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != "127.0.0.1" {
			t.Fatalf("expected 127.0.0.1 for %s, got ok=%v resp=%v", name, ok, resp)
		}
		reqAAAA := new(dns.Msg)
		reqAAAA.SetQuestion(name, dns.TypeAAAA)
		resp6, ok := eng.Lookup(reqAAAA, client)
		if !ok || len(resp6.Answer) != 1 || resp6.Answer[0].(*dns.AAAA).AAAA.String() != "::1" {
			t.Fatalf("expected ::1 for %s, got ok=%v resp=%v", name, ok, resp6)
		}
	}

	// 2. IPv4 & IPv6 loopback reverse PTR -> localhost.
	for _, ptr := range []string{"1.0.0.127.in-addr.arpa.", ipv6LoopbackPTR} {
		req := new(dns.Msg)
		req.SetQuestion(ptr, dns.TypePTR)
		resp, ok := eng.Lookup(req, client)
		if !ok || len(resp.Answer) != 1 || resp.Answer[0].(*dns.PTR).Ptr != "localhost." {
			t.Fatalf("expected PTR localhost. for %s, got ok=%v resp=%v", ptr, ok, resp)
		}
	}

	// 3. RFC 6303 private reverse & RFC 6761 invalid. / RFC 7686 onion. -> authoritative NXDOMAIN
	for _, qname := range []string{
		"1.1.168.192.in-addr.arpa.",
		"5.0.0.10.in-addr.arpa.",
		"1.0.20.172.in-addr.arpa.",
		"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa.",
		"broken.invalid.",
		"hidden.onion.",
	} {
		req := new(dns.Msg)
		req.SetQuestion(qname, dns.TypePTR)
		resp, ok := eng.Lookup(req, client)
		if !ok || !resp.Authoritative || resp.Rcode != dns.RcodeNameError {
			t.Fatalf("expected authoritative NXDOMAIN for %s, got ok=%v rcode=%d", qname, ok, resp.Rcode)
		}
	}

	// 4. Ordinary public domain is NOT intercepted.
	reqPub := new(dns.Msg)
	reqPub.SetQuestion("example.com.", dns.TypeA)
	if _, ok := eng.Lookup(reqPub, client); ok {
		t.Fatal("public domain example.com. must not be claimed by local special zones")
	}

	// 5. User-configured zone overrides built-in RFC 6303 reverse zone cleanly.
	z := &store.Zone{Name: "168.192.in-addr.arpa.", Type: "primary"}
	_ = st.CreateZone(ctx, z)
	_ = st.CreateRecord(ctx, &store.Record{ZoneID: z.ID, Name: "1.1.168.192.in-addr.arpa.", Type: "PTR", TTL: 300, Value: "router.lan."})
	_ = eng.Reload(ctx)

	reqCustom := new(dns.Msg)
	reqCustom.SetQuestion("1.1.168.192.in-addr.arpa.", dns.TypePTR)
	respCustom, ok := eng.Lookup(reqCustom, client)
	if !ok || respCustom.Rcode != dns.RcodeSuccess || len(respCustom.Answer) != 1 || respCustom.Answer[0].(*dns.PTR).Ptr != "router.lan." {
		t.Fatalf("user zone should override RFC 6303 local zone, got ok=%v resp=%v", ok, respCustom)
	}
}
