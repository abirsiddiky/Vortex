package authority

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/config"
	"github.com/vortex-dns/vortex/internal/store"
)

func TestTSIGVerificationAndRFC8945Truncation(t *testing.T) {
	st, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	secretB64 := base64.StdEncoding.EncodeToString([]byte("super-secret-tsig-key-material-32b"))
	if err := st.CreateTSIGKey(ctx, &store.TSIGKey{
		Name:      "xfr.vortex.test.",
		Algorithm: dns.HmacSHA256,
		Secret:    secretB64,
	}); err != nil {
		t.Fatal(err)
	}

	eng := New(config.Default().Authority, st, nil)
	if err := eng.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	prov := eng.TSIGProvider()
	payload := []byte("dns-tsig-canonical-wire-payload")

	// 1. Full HMAC-SHA256 (32 bytes) generates and verifies cleanly.
	tsig := &dns.TSIG{
		Hdr:       dns.RR_Header{Name: "xfr.vortex.test.", Rrtype: dns.TypeTSIG, Class: dns.ClassANY},
		Algorithm: dns.HmacSHA256,
	}
	fullMAC, err := prov.Generate(payload, tsig)
	if err != nil || len(fullMAC) != 32 {
		t.Fatalf("expected 32-byte SHA-256 MAC, got len=%d err=%v", len(fullMAC), err)
	}
	tsig.MAC = hex.EncodeToString(fullMAC)
	tsig.MACSize = uint16(len(fullMAC))
	if err := prov.Verify(payload, tsig); err != nil {
		t.Fatalf("full TSIG verify failed: %v", err)
	}

	// 2. RFC 8945 §5.3 valid truncation (16 bytes = L/2 >= 10) generates & verifies cleanly.
	truncTSIG := &dns.TSIG{
		Hdr:       dns.RR_Header{Name: "xfr.vortex.test.", Rrtype: dns.TypeTSIG, Class: dns.ClassANY},
		Algorithm: dns.HmacSHA256,
		MACSize:   16,
	}
	truncMAC, err := prov.Generate(payload, truncTSIG)
	if err != nil || len(truncMAC) != 16 {
		t.Fatalf("expected 16-byte truncated MAC, got len=%d err=%v", len(truncMAC), err)
	}
	truncTSIG.MAC = hex.EncodeToString(truncMAC)
	if err := prov.Verify(payload, truncTSIG); err != nil {
		t.Fatalf("valid 16-byte truncated TSIG verify failed: %v", err)
	}

	// 3. RFC 8945 §5.3.1 invalid over-truncation (15 bytes < L/2 = 16) MUST be rejected!
	tooShort := &dns.TSIG{
		Hdr:       dns.RR_Header{Name: "xfr.vortex.test.", Rrtype: dns.TypeTSIG, Class: dns.ClassANY},
		Algorithm: dns.HmacSHA256,
		MACSize:   15,
		MAC:       hex.EncodeToString(fullMAC[:15]),
	}
	if err := prov.Verify(payload, tooShort); err == nil {
		t.Fatal("expected over-truncated 15-byte SHA-256 TSIG MAC to be rejected")
	}
	if _, err := prov.Generate(payload, tooShort); err == nil {
		t.Fatal("expected Generate with MACSize=15 (< L/2) to fail")
	}

	// 4. Algorithm downgrade/mismatch MUST be rejected.
	wrongAlg := &dns.TSIG{
		Hdr:       dns.RR_Header{Name: "xfr.vortex.test.", Rrtype: dns.TypeTSIG, Class: dns.ClassANY},
		Algorithm: dns.HmacSHA1,
		MAC:       hex.EncodeToString(fullMAC[:20]),
	}
	if err := prov.Verify(payload, wrongAlg); err == nil {
		t.Fatal("expected mismatched TSIG algorithm to be rejected")
	}
}

func TestCondenseIXFRChanges(t *testing.T) {
	changes := []store.ZoneChange{
		// Serial 1->2: add temp, delete old (first time)
		{FromSerial: 1, ToSerial: 2, Action: "add", RecordName: "temp.ex.test.", RecordType: "A", RecordTTL: 300, RecordData: "1.1.1.1"},
		{FromSerial: 1, ToSerial: 2, Action: "delete", RecordName: "old.ex.test.", RecordType: "A", RecordTTL: 300, RecordData: "2.2.2.2"},
		// Serial 2->3: delete temp (cancels add!), duplicate delete of old, add api v1
		{FromSerial: 2, ToSerial: 3, Action: "delete", RecordName: "temp.ex.test.", RecordType: "A", RecordTTL: 300, RecordData: "1.1.1.1"},
		{FromSerial: 2, ToSerial: 3, Action: "delete", RecordName: "old.ex.test.", RecordType: "A", RecordTTL: 300, RecordData: "2.2.2.2"},
		{FromSerial: 2, ToSerial: 3, Action: "add", RecordName: "api.ex.test.", RecordType: "A", RecordTTL: 300, RecordData: "3.3.3.3"},
		// Serial 3->4: update api v1->v2 (delete 3.3.3.3 cancels its own add; only 4.4.4.4 remains)
		{FromSerial: 3, ToSerial: 4, Action: "delete", RecordName: "api.ex.test.", RecordType: "A", RecordTTL: 300, RecordData: "3.3.3.3"},
		{FromSerial: 3, ToSerial: 4, Action: "add", RecordName: "api.ex.test.", RecordType: "A", RecordTTL: 300, RecordData: "4.4.4.4"},
	}

	deletes, adds := CondenseIXFRChanges(changes)
	if len(deletes) != 1 || deletes[0].RecordName != "old.ex.test." || deletes[0].RecordData != "2.2.2.2" {
		t.Fatalf("expected single condensed delete (old.ex.test.), got %+v", deletes)
	}
	if len(adds) != 1 || adds[0].RecordName != "api.ex.test." || adds[0].RecordData != "4.4.4.4" {
		t.Fatalf("expected single condensed add (api.ex.test. -> 4.4.4.4), got %+v", adds)
	}
}

func TestTSIGAuthenticatedAXFRNotifyAndEDNSExpire(t *testing.T) {
	ctx := context.Background()
	secretB64 := base64.StdEncoding.EncodeToString([]byte("shared-tsig-transfer-secret-256b"))

	// --- Primary engine ---
	primStore, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer primStore.Close()
	_ = primStore.CreateTSIGKey(ctx, &store.TSIGKey{Name: "sync-key.test.", Algorithm: dns.HmacSHA256, Secret: secretB64})
	pz := &store.Zone{
		Name:          "tsig.test.",
		Type:          "primary",
		Serial:        2026122201,
		Refresh:       3600,
		Retry:         600,
		Expire:        1800, // 30 minutes
		MinTTL:        300,
		AllowTransfer: []string{"127.0.0.1/32"},
		TSIGKeyName:   "sync-key.test.",
	}
	_ = primStore.CreateZone(ctx, pz)
	_ = primStore.CreateRecord(ctx, &store.Record{ZoneID: pz.ID, Name: "web.tsig.test.", Type: "A", TTL: 300, Value: "198.51.100.77"})

	primCfg := config.Default().Authority
	primCfg.DNSSECEnabled = false
	primEng := New(primCfg, primStore, nil)
	if err := primEng.Reload(ctx); err != nil {
		t.Fatal(err)
	}

	// Start a real TCP DNS server for primary with Engine.TSIGProvider().
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	primAddr := ln.Addr().String()
	primSrv := &dns.Server{
		Listener:     ln,
		TsigProvider: primEng.TSIGProvider(),
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			ip := netip.MustParseAddr("127.0.0.1")
			if r.Opcode == dns.OpcodeNotify {
				primEng.HandleNotify(ctx, w, r, ip)
				return
			}
			if len(r.Question) > 0 && (r.Question[0].Qtype == dns.TypeAXFR || r.Question[0].Qtype == dns.TypeIXFR) {
				primEng.HandleTransfer(ctx, w, r, ip)
				return
			}
			if resp, ok := primEng.Lookup(r, ip); ok {
				if tsig := r.IsTsig(); tsig != nil && w.TsigStatus() == nil {
					resp.SetTsig(tsig.Hdr.Name, tsig.Algorithm, 300, time.Now().Unix())
				}
				_ = w.WriteMsg(resp)
			}
		}),
	}
	go func() { _ = primSrv.ActivateAndServe() }()
	defer primSrv.Shutdown()

	// 1. Unsigned AXFR against TSIG-protected zone MUST fail / be refused.
	unsignedReq := new(dns.Msg)
	unsignedReq.SetAxfr("tsig.test.")
	trUnsigned := &dns.Transfer{DialTimeout: 2 * time.Second, ReadTimeout: 2 * time.Second}
	if ch, err := trUnsigned.In(unsignedReq, primAddr); err == nil {
		gotRecords := 0
		for env := range ch {
			if env.Error == nil {
				gotRecords += len(env.RR)
			}
		}
		if gotRecords > 0 {
			t.Fatalf("unsigned AXFR must be refused when zone requires TSIG, got %d RRs", gotRecords)
		}
	}

	// 2. Secondary engine with matching TSIG key pulls zone via AXFR + probes RFC 7314 EDNS EXPIRE.
	secStore, err := store.OpenSQLite(":memory:", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer secStore.Close()
	_ = secStore.CreateTSIGKey(ctx, &store.TSIGKey{Name: "sync-key.test.", Algorithm: dns.HmacSHA256, Secret: secretB64})
	sz := &store.Zone{
		Name:        "tsig.test.",
		Type:        "secondary",
		MasterAddr:  primAddr,
		Expire:      86400, // larger than primary's 1800s -> EDNS EXPIRE should clamp to <= 1800s!
		TSIGKeyName: "sync-key.test.",
	}
	_ = secStore.CreateZone(ctx, sz)
	secCfg := config.Default().Authority
	secCfg.DNSSECEnabled = false
	secEng := New(secCfg, secStore, nil)
	if err := secEng.Reload(ctx); err != nil {
		t.Fatal(err)
	}

	if err := secEng.PullSecondaryZone(ctx, "tsig.test."); err != nil {
		t.Fatalf("TSIG-authenticated PullSecondaryZone failed: %v", err)
	}
	if !secEng.ZoneIsActive("tsig.test.", "") {
		t.Fatal("expected freshly synced secondary zone to be active")
	}

	// Verify pulled A record is served authoritatively.
	qA := new(dns.Msg)
	qA.SetQuestion("web.tsig.test.", dns.TypeA)
	respA, ok := secEng.Lookup(qA, netip.MustParseAddr("127.0.0.1"))
	if !ok || !respA.Authoritative || len(respA.Answer) != 1 || respA.Answer[0].(*dns.A).A.String() != "198.51.100.77" {
		t.Fatalf("expected pulled secondary record 198.51.100.77, got ok=%v aa=%v ans=%v", ok, respA.Authoritative, respA.Answer)
	}

	// Verify RFC 7314 EDNS EXPIRE was applied (remaining expire <= 1800s, not 86400s).
	secZR := secEng.snap.Load().zonesByView[""]["tsig.test."]
	if rem := secZR.remainingExpireSeconds(time.Now().UTC()); rem == 0 || rem > 1800 {
		t.Fatalf("expected RFC 7314 EDNS EXPIRE clamped to (0, 1800], got %d", rem)
	}

	// 3. Secondary zone expiry (IsActive = false): once expired, Lookup returns SERVFAIL (AA=0)!
	secEng.SetSecondaryExpireAt("tsig.test.", "", time.Now().UTC().Add(-10*time.Second))
	if secEng.ZoneIsActive("tsig.test.", "") {
		t.Fatal("expected expired secondary zone to report ZoneIsActive == false")
	}
	respExp, ok := secEng.Lookup(qA, netip.MustParseAddr("127.0.0.1"))
	if !ok || respExp.Authoritative || respExp.Rcode != dns.RcodeServerFailure {
		t.Fatalf("expired secondary zone must return SERVFAIL (AA=0), got ok=%v aa=%v rcode=%d",
			ok, respExp.Authoritative, respExp.Rcode)
	}
}
