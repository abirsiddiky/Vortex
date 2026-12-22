package cache

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func packQuery(t testing.TB, name string, qtype uint16, id uint16, rd bool, opts ...dns.EDNS0) []byte {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	m.Id = id
	m.RecursionDesired = rd
	if len(opts) > 0 {
		m.SetEdns0(1232, false)
		opt := m.IsEdns0()
		opt.Option = append(opt.Option, opts...)
	}
	wire, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func TestPacketCachePatchingCookieECSAndDeferral(t *testing.T) {
	pc := NewPacketCache(PacketOptions{
		MaxMemoryBytes: 4 * 1024 * 1024,
		MaxTTL:         3600,
	})

	req1 := packQuery(t, "example.com.", dns.TypeA, 0x1111, true, &dns.EDNS0_COOKIE{
		Code:   dns.EDNS0COOKIE,
		Cookie: "0102030405060708",
	})
	var lowerBuf [256]byte
	wq1, n1, ok := ParseWireQuestion(req1, lowerBuf[:])
	if !ok || !wq1.Cacheable || string(lowerBuf[:n1]) != "example.com." {
		t.Fatalf("ParseWireQuestion failed: ok=%v wq=%+v name=%q", ok, wq1, string(lowerBuf[:n1]))
	}

	respMsg := makeAResponse("example.com.", "93.184.216.34", 120)
	respMsg.Id = 0x1111
	respMsg.Compress = true
	respWire, err := respMsg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	pc.SetWire(req1, wq1, "", false, respWire, 120, PacketOriginCached)

	// Rewind storedAt by 20s to test in-place TTL aging deterministically.
	key := makePacketKey(req1[wq1.QNameStart:wq1.QNameEnd], wq1.QType, wq1.QClass, wq1.DO, wq1.CD, false, "")
	sh := &pc.shards[key.h1&packetShardMask]
	sh.mu.Lock()
	sh.items[key].storedAt = time.Now().Unix() - 20
	sh.mu.Unlock()

	// Second query: different TxID, RD=false, mixed 0x20 casing, and a DIFFERENT EDNS COOKIE.
	req2 := packQuery(t, "ExAmPlE.CoM.", dns.TypeA, 0xBEEF, false, &dns.EDNS0_COOKIE{
		Code:   dns.EDNS0COOKIE,
		Cookie: "ffeeddccbbaa9988",
	})
	wq2, _, ok := ParseWireQuestion(req2, lowerBuf[:])
	if !ok || !wq2.Cacheable {
		t.Fatalf("req2 should be cacheable (EDNS cookie ignored): %+v", wq2)
	}

	dst := make([]byte, 4096)
	out, qname, rcode, origin, hit, _ := pc.GetWire(req2, wq2, "", false, dst)
	if !hit || qname != "example.com." || rcode != dns.RcodeSuccess || origin != PacketOriginCached {
		t.Fatalf("expected packet cache hit, got hit=%v qname=%q rcode=%d", hit, qname, rcode)
	}

	got := new(dns.Msg)
	if err := got.Unpack(out); err != nil {
		t.Fatalf("Unpack patched wire: %v", err)
	}
	if got.Id != 0xBEEF {
		t.Fatalf("expected TxID 0xBEEF, got 0x%X", got.Id)
	}
	if got.RecursionDesired {
		t.Fatal("expected RD=false patched from req2")
	}
	if got.Question[0].Name != "ExAmPlE.CoM." {
		t.Fatalf("expected 0x20 casing preserved, got %q", got.Question[0].Name)
	}
	if got.Answer[0].Header().Ttl > 101 || got.Answer[0].Header().Ttl < 98 {
		t.Fatalf("expected TTL aged by ~20s (from 120 -> ~100), got %d", got.Answer[0].Header().Ttl)
	}

	// ECS option must bypass packet cache.
	reqECS := packQuery(t, "example.com.", dns.TypeA, 0x2222, true, &dns.EDNS0_SUBNET{
		Code:          dns.EDNS0SUBNET,
		Family:        1,
		SourceNetmask: 24,
		Address:       net.ParseIP("198.51.100.0"),
	})
	wqECS, _, ok := ParseWireQuestion(reqECS, lowerBuf[:])
	if !ok || wqECS.Cacheable || !wqECS.HasECS {
		t.Fatalf("ECS query must not be packet-cacheable: %+v", wqECS)
	}

	// Verify non-blocking TryRLock deferral when shard write lock is held.
	sh.mu.Lock()
	_, _, _, _, deferredHit, _ := pc.GetWire(req2, wq2, "", false, dst)
	sh.mu.Unlock()
	if deferredHit {
		t.Fatal("expected miss/deferral when shard write lock is held")
	}
	if st := pc.Stats(); st.DeferredLookups != 1 {
		t.Fatalf("expected DeferredLookups=1, got %d", st.DeferredLookups)
	}

	// Verify zero heap allocations on GetWire hit!
	allocs := testing.AllocsPerRun(200, func() {
		wq, _, _ := ParseWireQuestion(req2, lowerBuf[:])
		_, _, _, _, h, _ := pc.GetWire(req2, wq, "", false, dst)
		if !h {
			t.Fatal("expected hit")
		}
	})
	if allocs != 0 {
		t.Fatalf("expected 0 allocs/op on ParseWireQuestion+GetWire hit, got %.1f", allocs)
	}

	// Verify FlushDomain removes matching domain.
	if removed := pc.FlushDomain("example.com"); removed != 1 {
		t.Fatalf("expected FlushDomain to remove 1 entry, got %d", removed)
	}
	if _, _, _, _, h, _ := pc.GetWire(req2, wq2, "", false, dst); h {
		t.Fatal("expected miss after FlushDomain")
	}
}

func BenchmarkPacketCacheGetWire(b *testing.B) {
	pc := NewPacketCache(PacketOptions{MaxMemoryBytes: 64 * 1024 * 1024})
	reqs := make([][]byte, 1024)
	wqs := make([]WireQuestion, 1024)
	var lowerBuf [256]byte

	for i := range reqs {
		name := fmt.Sprintf("svc-%d.api.example.com.", i)
		reqs[i] = packQuery(b, name, dns.TypeA, uint16(i), true)
		wq, _, ok := ParseWireQuestion(reqs[i], lowerBuf[:])
		if !ok {
			b.Fatal("parse failed")
		}
		wqs[i] = wq
		resp := makeAResponse(name, "198.51.100.1", 300)
		resp.Compress = true
		wire, err := resp.Pack()
		if err != nil {
			b.Fatal(err)
		}
		pc.SetWire(reqs[i], wq, "", false, wire, 300, PacketOriginCached)
	}

	b.ResetTimer()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		dst := make([]byte, 4096)
		var lbuf [256]byte
		i := 0
		for pb.Next() {
			req := reqs[i&1023]
			wq, _, _ := ParseWireQuestion(req, lbuf[:])
			_, _, _, _, hit, _ := pc.GetWire(req, wq, "", false, dst)
			if !hit {
				b.Fatal("unexpected miss")
			}
			i++
		}
	})
}
