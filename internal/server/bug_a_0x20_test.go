package server

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/cache"
	"github.com/vortex-dns/vortex/internal/config"
	"github.com/vortex-dns/vortex/internal/resolver"
)

// startCaseEchoUpstream starts a local UDP DNS server that echoes whatever QNAME case it receives
// (or forces lowercase when forceLower is true) and optionally returns a CNAME chain + Authority/Additional RRs.
func startCaseEchoUpstream(t *testing.T, forceLower bool, withCNAME bool) (string, *atomic.Int64, *atomic.Int64, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var totalQueries atomic.Int64
	var nonLowerQueries atomic.Int64

	srv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			totalQueries.Add(1)
			q := r.Question[0]
			if q.Name != strings.ToLower(q.Name) {
				nonLowerQueries.Add(1)
			}
			respName := q.Name
			if forceLower {
				respName = strings.ToLower(q.Name)
			}
			resp := new(dns.Msg)
			resp.SetReply(r)
			resp.Question[0].Name = respName
			if withCNAME {
				resp.Answer = append(resp.Answer,
					&dns.CNAME{
						Hdr:    dns.RR_Header{Name: respName, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 120},
						Target: "edge.cdn.example.",
					},
					&dns.A{
						Hdr: dns.RR_Header{Name: "edge.cdn.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
						A:   net.ParseIP("198.51.100.20"),
					},
				)
			} else {
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: respName, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
					A:   net.ParseIP("198.51.100.10"),
				})
				resp.Ns = append(resp.Ns, &dns.NS{
					Hdr: dns.RR_Header{Name: respName, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 120},
					Ns:  "ns1.example.",
				})
			}
			_ = w.WriteMsg(resp)
		}),
	}
	ready := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(ready) }
	go func() { _ = srv.ActivateAndServe() }()
	<-ready

	return pc.LocalAddr().String(), &totalQueries, &nonLowerQueries, func() { _ = srv.Shutdown() }
}

func assertExactQNameCase(t *testing.T, label string, resp *dns.Msg, wantQName string) {
	t.Helper()
	if resp == nil || resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("%s: expected NOERROR response, got %+v", label, resp)
	}
	if len(resp.Question) == 0 || resp.Question[0].Name != wantQName {
		t.Fatalf("%s: Question[0].Name = %q, want exact client case %q", label, resp.Question[0].Name, wantQName)
	}
	if len(resp.Answer) == 0 {
		t.Fatalf("%s: expected non-empty Answer section", label)
	}
	for i, rr := range resp.Answer {
		if strings.EqualFold(rr.Header().Name, wantQName) && rr.Header().Name != wantQName {
			t.Fatalf("%s: Answer[%d].Name leaked case %q, want exact client case %q", label, i, rr.Header().Name, wantQName)
		}
	}
	for i, rr := range resp.Ns {
		if strings.EqualFold(rr.Header().Name, wantQName) && rr.Header().Name != wantQName {
			t.Fatalf("%s: Ns[%d].Name leaked case %q, want exact client case %q", label, i, rr.Header().Name, wantQName)
		}
	}
}

func TestBugA_0x20NeverLeaksOverUDPTCPDoHCacheParallelAndCNAME(t *testing.T) {
	up1, _, _, stop1 := startCaseEchoUpstream(t, false, false)
	defer stop1()
	up2, _, _, stop2 := startCaseEchoUpstream(t, false, false)
	defer stop2()

	rcfg := config.Default().Resolver
	rcfg.Mode = "forward"
	rcfg.Strategy = "parallel"
	rcfg.Use0x20 = true
	rcfg.DNSSECValidate = false
	rcfg.Upstreams = []config.UpstreamConfig{
		{Name: "u1", Address: "udp://" + up1},
		{Name: "u2", Address: "udp://" + up2},
	}

	res, err := resolver.New(rcfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := cache.New(cache.Options{MaxMemoryBytes: 8 * 1024 * 1024})
	pipe := NewPipeline(nil, nil, nil, c, res, nil, true, 128)

	// Start real UDP + TCP + DoH Server listeners on ephemeral ports.
	scfg := config.Default().DNS
	scfg.ListenUDP = "127.0.0.1:0"
	scfg.ListenTCP = "127.0.0.1:0"
	srv := New(scfg, pipe, nil)
	dohHandler := srv.DoHHandler()
	dohSrv := httptest.NewServer(dohHandler)
	defer dohSrv.Close()

	// Helper to run ProcessMsgToWire (UDP/TCP path) and DoH POST path.
	runProto := func(proto, qname string) *dns.Msg {
		req := new(dns.Msg)
		req.SetQuestion(qname, dns.TypeA)
		req.RecursionDesired = true
		if proto == "doh" {
			wire, err := req.Pack()
			if err != nil {
				t.Fatal(err)
			}
			httpReq, _ := http.NewRequest(http.MethodPost, dohSrv.URL+"/dns-query", bytes.NewReader(wire))
			httpReq.Header.Set("Content-Type", "application/dns-message")
			httpResp, err := http.DefaultClient.Do(httpReq)
			if err != nil {
				t.Fatal(err)
			}
			defer httpResp.Body.Close()
			body, _ := io.ReadAll(httpResp.Body)
			out := new(dns.Msg)
			if err := out.Unpack(body); err != nil {
				t.Fatal(err)
			}
			return out
		}
		buf := make([]byte, 4096)
		packed, ok := pipe.ProcessMsgToWire(context.Background(), req, netip.MustParseAddr("127.0.0.1"), proto, buf)
		if !ok {
			t.Fatalf("%s ProcessMsgToWire failed for %s", proto, qname)
		}
		out := new(dns.Msg)
		if err := out.Unpack(packed); err != nil {
			t.Fatal(err)
		}
		return out
	}

	// Run multiple domains to guarantee 0x20 actually flips case on upstream queries (prob of all-lower on 18 letters = 2^-18).
	domains := []string{"claude.ai.", "SubDomain.Example.Org.", "ANOTHER.TEST.DOMAIN."}
	for _, d := range domains {
		// 1. UDP cache miss
		assertExactQNameCase(t, "UDP miss "+d, runProto("udp", d), d)
		// 2. UDP cache hit with DIFFERENT client case (same cache entry, re-cased on exit!)
		upper := strings.ToUpper(d)
		assertExactQNameCase(t, "UDP hit upper "+upper, runProto("udp", upper), upper)
		// 3. TCP hit with mixed case
		assertExactQNameCase(t, "TCP hit "+d, runProto("tcp", d), d)
		// 4. DoH hit with lowercase
		lower := strings.ToLower(d)
		assertExactQNameCase(t, "DoH hit "+lower, runProto("doh", lower), lower)
	}

	// 5. CNAME chain: first link owner must preserve client case, never leaked upstream 0x20 case.
	cnameUp, _, _, stopCNAME := startCaseEchoUpstream(t, false, true)
	defer stopCNAME()
	rcfg2 := rcfg
	rcfg2.Strategy = "fastest"
	rcfg2.Upstreams = []config.UpstreamConfig{{Name: "cname-up", Address: "udp://" + cnameUp}}
	res2, err := resolver.New(rcfg2, nil)
	if err != nil {
		t.Fatal(err)
	}
	c2 := cache.New(cache.Options{MaxMemoryBytes: 8 * 1024 * 1024})
	pipe2 := NewPipeline(nil, nil, nil, c2, res2, nil, true, 128)

	for _, cnameQ := range []string{"www.claude.ai.", "WwW.ClAuDe.Ai."} {
		req := new(dns.Msg)
		req.SetQuestion(cnameQ, dns.TypeA)
		req.RecursionDesired = true
		buf := make([]byte, 4096)
		packed, ok := pipe2.ProcessMsgToWire(context.Background(), req, netip.MustParseAddr("127.0.0.1"), "udp", buf)
		if !ok {
			t.Fatalf("CNAME query failed for %s", cnameQ)
		}
		out := new(dns.Msg)
		if err := out.Unpack(packed); err != nil {
			t.Fatal(err)
		}
		assertExactQNameCase(t, "CNAME "+cnameQ, out, cnameQ)
	}
}

func TestBugA_0x20NonEchoingUpstreamRetriesOnceAndRemembers(t *testing.T) {
	// Upstream always lowercases responses (does NOT echo 0x20 randomization).
	upAddr, totalQ, nonLowerQ, stop := startCaseEchoUpstream(t, true, false)
	defer stop()

	rcfg := config.Default().Resolver
	rcfg.Mode = "forward"
	rcfg.Strategy = "fastest"
	rcfg.Use0x20 = true
	rcfg.DNSSECValidate = false
	rcfg.Upstreams = []config.UpstreamConfig{{Name: "lower-only", Address: "udp://" + upAddr}}

	res, err := resolver.New(rcfg, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Query 1: uses a long lowercase name so 0x20 flips at least one bit -> upstream lowercases it ->
	// resolver must detect mismatch, remember upstream as non-0x20 for 1 hour, retry once without 0x20,
	// and succeed (NOERROR, not SERVFAIL)!
	q1 := new(dns.Msg)
	q1.SetQuestion("abcdefghijklmnopqrstuvwxyz.example.com.", dns.TypeA)
	q1.RecursionDesired = true
	out1, err := res.Resolve(context.Background(), q1, netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		t.Fatalf("expected non-echoing upstream to succeed via single retry without 0x20, got err=%v", err)
	}
	assertExactQNameCase(t, "non-0x20 q1", out1.Msg, "abcdefghijklmnopqrstuvwxyz.example.com.")

	// Expect 2 upstream exchanges on q1 (1 with 0x20 + 1 retry without 0x20) and 1 non-lower query.
	if totalQ.Load() != 2 {
		t.Fatalf("expected 2 upstream exchanges on first query (0x20 + fallback retry), got %d", totalQ.Load())
	}
	if nonLowerQ.Load() != 1 {
		t.Fatalf("expected 1 randomized query before cooldown, got %d", nonLowerQ.Load())
	}

	// Query 2: upstream is remembered for 1 hour -> must NOT send randomized 0x20, succeeds in 1 exchange!
	q2 := new(dns.Msg)
	q2.SetQuestion("zyxwvutsrqponmlkjihgfedcba.example.com.", dns.TypeA)
	q2.RecursionDesired = true
	out2, err := res.Resolve(context.Background(), q2, netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		t.Fatalf("second query failed: %v", err)
	}
	assertExactQNameCase(t, "non-0x20 q2", out2.Msg, "zyxwvutsrqponmlkjihgfedcba.example.com.")
	if totalQ.Load() != 3 {
		t.Fatalf("expected exactly 1 upstream exchange on second query (total=3), got %d", totalQ.Load())
	}
	if nonLowerQ.Load() != 1 {
		t.Fatalf("expected upstream cooldown to skip 0x20 on second query (nonLower still 1), got %d", nonLowerQ.Load())
	}
	_ = time.Second
}
