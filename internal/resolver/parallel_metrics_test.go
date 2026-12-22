package resolver

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/config"
)

func startMockUDPServer(t *testing.T, handler dns.HandlerFunc) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp4: %v", err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: handler}
	ready := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(ready) }
	go func() { _ = srv.ActivateAndServe() }()
	<-ready
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func TestParallelRaceCancellationsNotCountedAsErrors(t *testing.T) {
	fastAddr := startMockUDPServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(r)
		resp.Answer = append(resp.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("1.2.3.4"),
		})
		_ = w.WriteMsg(resp)
	})

	slowAddr := startMockUDPServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(150 * time.Millisecond)
		resp := new(dns.Msg)
		resp.SetReply(r)
		resp.Answer = append(resp.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("5.6.7.8"),
		})
		_ = w.WriteMsg(resp)
	})

	servfailAddr := startMockUDPServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetRcode(r, dns.RcodeServerFailure)
		_ = w.WriteMsg(resp)
	})

	cfg := config.Default().Resolver
	cfg.Mode = "forward"
	cfg.Strategy = "parallel"
	cfg.DNSSECValidate = false
	cfg.Use0x20 = false
	cfg.Timeout = config.Duration{Duration: 1 * time.Second}
	cfg.Upstreams = []config.UpstreamConfig{
		{Name: "Fast UDP", Address: "udp://" + fastAddr},
		{Name: "Slow UDP", Address: "udp://" + slowAddr},
		{Name: "ServFail UDP", Address: "udp://" + servfailAddr},
	}

	res, err := New(cfg, nil)
	if err != nil {
		t.Fatalf("new resolver: %v", err)
	}

	for i := 0; i < 10; i++ {
		q := new(dns.Msg)
		q.SetQuestion("race.example.com.", dns.TypeA)
		out, err := res.Resolve(context.Background(), q, netip.MustParseAddr("10.0.0.1"))
		if err != nil || out == nil {
			t.Fatalf("query %d failed: %v", i, err)
		}
		if out.Upstream != "Fast UDP" {
			t.Fatalf("expected Fast UDP to win, got %q", out.Upstream)
		}
	}

	// Wait slightly past slowAddr's 150ms delay so losing goroutines finish recording Cancelled.
	time.Sleep(220 * time.Millisecond)

	statsByName := make(map[string]UpstreamStats)
	for _, st := range res.UpstreamStats() {
		statsByName[st.Name] = st
	}

	fast := statsByName["Fast UDP"]
	if fast.Won != 10 || fast.Errors != 0 || !fast.Healthy {
		t.Fatalf("Fast UDP stats unexpected: %+v", fast)
	}

	slow := statsByName["Slow UDP"]
	if slow.Errors != 0 {
		t.Fatalf("Slow UDP cancelled queries must NOT be counted as errors, got Errors=%d (%+v)", slow.Errors, slow)
	}
	if slow.Cancelled == 0 {
		t.Fatalf("expected Slow UDP Cancelled > 0, got %+v", slow)
	}
	if !slow.Healthy || slow.LastError != "" {
		t.Fatalf("Slow UDP must stay Healthy with empty LastError after race cancellations, got %+v", slow)
	}

	sf := statsByName["ServFail UDP"]
	if sf.Errors == 0 {
		t.Fatalf("real SERVFAIL responses MUST still be counted in Errors, got %+v", sf)
	}
}
