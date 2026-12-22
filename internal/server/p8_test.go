package server

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/config"
	"github.com/vortex-dns/vortex/internal/resolver"
	"github.com/vortex-dns/vortex/internal/security"
)

func TestP8DropQR1ReflectionPackets(t *testing.T) {
	pipe, cleanup := setupTestPipeline(t)
	defer cleanup()

	ctx := context.Background()
	client := netip.MustParseAddr("192.168.1.10")
	dst := make([]byte, 4096)

	refl := new(dns.Msg)
	refl.SetQuestion("example.org.", dns.TypeA)
	refl.Response = true // QR=1!
	reflWire, _ := refl.Pack()

	if resp := pipe.Process(ctx, refl, client, "udp"); resp != nil {
		t.Fatalf("Process must silently drop QR=1 packet, got %v", resp)
	}
	if _, ok := pipe.ProcessMsgToWire(ctx, refl, client, "udp", dst); ok {
		t.Fatal("ProcessMsgToWire must silently drop QR=1 packet")
	}
	if _, ok := pipe.ProcessWire(ctx, reflWire, client, "udp", dst); ok {
		t.Fatal("ProcessWire must silently drop QR=1 packet")
	}
}

func TestP8SilentUDPDropOnACLDeny(t *testing.T) {
	pipe, cleanup := setupTestPipeline(t)
	defer cleanup()

	secCfg := config.Default().Security
	secCfg.DenyCIDRs = []string{"198.51.100.0/24"}
	pipe.Guard = security.New(secCfg)

	ctx := context.Background()
	denied := netip.MustParseAddr("198.51.100.7")

	req := new(dns.Msg)
	req.SetQuestion("example.org.", dns.TypeA)
	req.SetEdns0(1232, false)

	// UDP ACL deny -> silent drop (nil response, zero amplification).
	if respUDP := pipe.Process(ctx, req, denied, "udp"); respUDP != nil {
		t.Fatalf("expected silent nil drop on UDP ACL deny, got %v", respUDP)
	}

	// TCP ACL deny -> explicit REFUSED + EDE Prohibited.
	respTCP := pipe.Process(ctx, req, denied, "tcp")
	if respTCP == nil || respTCP.Rcode != dns.RcodeRefused {
		t.Fatalf("expected REFUSED on TCP ACL deny, got %v", respTCP)
	}
	if code, _, ok := resolver.ExtractEDE(respTCP); !ok || code != dns.ExtendedErrorCodeProhibited {
		t.Fatalf("expected EDE Prohibited on TCP ACL deny, got ok=%v code=%d", ok, code)
	}
}

func TestP8StripAdditionalGlueBeforeUDPTC1(t *testing.T) {
	req := new(dns.Msg)
	req.SetQuestion("mail.example.com.", dns.TypeMX)
	// No EDNS0 -> 512-byte UDP limit.

	resp := new(dns.Msg)
	resp.SetReply(req)
	// Answer fits comfortably under 512 bytes (~160 bytes).
	for i := 1; i <= 4; i++ {
		resp.Answer = append(resp.Answer, &dns.MX{
			Hdr:        dns.RR_Header{Name: "mail.example.com.", Rrtype: dns.TypeMX, Class: dns.ClassINET, Ttl: 300},
			Preference: uint16(i * 10),
			Mx:         fmt.Sprintf("mx%d.mail.example.com.", i),
		})
	}
	// Additional glue pushes total size well over 512 bytes.
	for i := 1; i <= 24; i++ {
		resp.Extra = append(resp.Extra, &dns.A{
			Hdr: dns.RR_Header{Name: fmt.Sprintf("mx%d.mail.example.com.", i), Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
			A:   net.IPv4(198, 51, 100, byte(i)),
		})
	}

	dst := make([]byte, 4096)
	packed, err := packResponseWithGlueStrip(req, resp, "udp", dst)
	if err != nil {
		t.Fatalf("packResponseWithGlueStrip: %v", err)
	}
	var out dns.Msg
	if err := out.Unpack(packed); err != nil {
		t.Fatalf("unpack: %v", err)
	}
	if out.Truncated {
		t.Fatalf("expected glue stripping to avoid TC=1 (len=%d)", len(packed))
	}
	if len(out.Answer) != 4 || len(out.Extra) != 0 {
		t.Fatalf("expected 4 MX answers with glue stripped, got ans=%d extra=%d", len(out.Answer), len(out.Extra))
	}
}

func TestP8OverloadSheddingPreservesPacketCache(t *testing.T) {
	pipe, cleanup := setupTestPipeline(t)
	defer cleanup()

	// Replace semaphore with a small 10-slot channel for deterministic >=85% overload testing.
	pipe.inflightSem = make(chan struct{}, 10)
	client := netip.MustParseAddr("192.168.1.10")
	ctx := context.Background()
	dst := make([]byte, 4096)

	// Warm hot.example.com. in wire PacketCache while not overloaded.
	hotReq := new(dns.Msg)
	hotReq.SetQuestion("hot.example.com.", dns.TypeA)
	hotReq.Id = 0x1111
	hotWire, _ := hotReq.Pack()
	if _, ok := pipe.ProcessWire(ctx, hotWire, client, "udp", dst); !ok {
		t.Fatal("warmup failed")
	}

	// Fill 8 of 10 slots so entering processWithOrigin occupies slot #9 (90% >= 85% overload threshold).
	for i := 0; i < 8; i++ {
		pipe.inflightSem <- struct{}{}
	}
	defer func() {
		for i := 0; i < 8; i++ {
			<-pipe.inflightSem
		}
	}()

	// 1. Wire PacketCache hit MUST still succeed under overload!
	hotReq.Id = 0x2222
	hotWire2, _ := hotReq.Pack()
	outHot, ok := pipe.ProcessWire(ctx, hotWire2, client, "udp", dst)
	if !ok || len(outHot) < 12 {
		t.Fatal("wire PacketCache hit should still serve under overload")
	}

	// 2. Uncached query MUST be shed immediately with SERVFAIL + EDE NotReady!
	coldReq := new(dns.Msg)
	coldReq.SetQuestion("cold.example.com.", dns.TypeA)
	coldReq.SetEdns0(1232, false)
	respCold := pipe.Process(ctx, coldReq, client, "udp")
	if respCold == nil || respCold.Rcode != dns.RcodeServerFailure {
		t.Fatalf("expected SERVFAIL under overload shedding, got %v", respCold)
	}
	if code, _, ok := resolver.ExtractEDE(respCold); !ok || code != dns.ExtendedErrorCodeNotReady {
		t.Fatalf("expected EDE NotReady on overload shed, got ok=%v code=%d", ok, code)
	}
	if pipe.OverloadShedCount() != 1 {
		t.Fatalf("expected OverloadShedCount=1, got %d", pipe.OverloadShedCount())
	}
}
