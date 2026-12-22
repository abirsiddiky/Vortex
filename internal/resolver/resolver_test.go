package resolver

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/config"
)

func startMockDNSUpstream(t *testing.T, delay time.Duration, ip string, counter *atomic.Int64) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			if counter != nil {
				counter.Add(1)
			}
			if delay > 0 {
				time.Sleep(delay)
			}
			m := new(dns.Msg)
			m.SetReply(r)
			m.RecursionAvailable = true
			if len(r.Question) > 0 && r.Question[0].Qtype == dns.TypeA {
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
					A:   net.ParseIP(ip),
				})
			}
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	return pc.LocalAddr().String(), func() { _ = srv.Shutdown() }
}

func TestResolverSingleflightAndParallelFastest(t *testing.T) {
	var slowHits, fastHits atomic.Int64
	slowAddr, stopSlow := startMockDNSUpstream(t, 80*time.Millisecond, "198.51.100.1", &slowHits)
	defer stopSlow()
	fastAddr, stopFast := startMockDNSUpstream(t, 5*time.Millisecond, "198.51.100.2", &fastHits)
	defer stopFast()

	cfg := config.Default().Resolver
	cfg.Mode = "forward"
	cfg.Strategy = "parallel"
	cfg.DNSSECValidate = false
	cfg.Upstreams = []config.UpstreamConfig{
		{Address: "udp://" + slowAddr, Name: "slow"},
		{Address: "udp://" + fastAddr, Name: "fast"},
	}

	res, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Launch 10 identical concurrent queries; singleflight must coalesce them into 1 upstream round!
	var wg sync.WaitGroup
	errs := make(chan error, 10)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(id uint16) {
			defer wg.Done()
			req := new(dns.Msg)
			req.Id = id
			req.SetQuestion("coalesce.example.com.", dns.TypeA)
			out, err := res.Resolve(context.Background(), req, netip.MustParseAddr("192.0.2.1"))
			if err != nil {
				errs <- err
				return
			}
			if out.Msg.Id != id || out.Upstream != "fast" {
				errs <- err
			}
		}(uint16(100 + i))
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("resolve error: %v", err)
		}
	}
	if fastHits.Load() > 2 {
		t.Fatalf("expected singleflight coalescing (~1 hit on fast upstream), got %d", fastHits.Load())
	}
}
