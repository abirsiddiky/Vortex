package cache

import (
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func makeAResponse(name, ip string, ttl uint32) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(name, dns.TypeA)
	m.Response = true
	m.RecursionAvailable = true
	m.Answer = append(m.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
		A:   net.ParseIP(ip),
	})
	return m
}

func TestCacheHitMissAndTTL(t *testing.T) {
	c := New(Options{
		MaxMemoryBytes:    16 * 1024 * 1024,
		MaxTTL:            3600,
		NegativeTTL:       120,
		PrefetchThreshold: 0.2,
		PrefetchMinHits:   2,
		ServeStale:        true,
		StaleMaxAge:       3600,
	})

	if res := c.Get("example.com.", dns.TypeA, dns.ClassINET, false, "", 10); res.Hit {
		t.Fatal("expected cache miss")
	}

	c.Set("example.com.", dns.TypeA, dns.ClassINET, false, "", makeAResponse("example.com.", "93.184.216.34", 60))

	res := c.Get("EXAMPLE.COM.", dns.TypeA, dns.ClassINET, false, "", 42)
	if !res.Hit || res.Msg == nil {
		t.Fatal("expected case-insensitive cache hit")
	}
	if res.Msg.Id != 42 {
		t.Fatalf("expected tx id 42, got %d", res.Msg.Id)
	}
	if len(res.Msg.Answer) != 1 || res.Msg.Answer[0].Header().Ttl == 0 {
		t.Fatalf("unexpected answer: %+v", res.Msg.Answer)
	}

	// Negative caching test
	nx := new(dns.Msg)
	nx.SetQuestion("nope.example.com.", dns.TypeA)
	nx.Response = true
	nx.Rcode = dns.RcodeNameError
	c.Set("nope.example.com.", dns.TypeA, dns.ClassINET, false, "", nx)

	negRes := c.Get("nope.example.com.", dns.TypeA, dns.ClassINET, false, "", 99)
	if !negRes.Hit || !negRes.Negative || negRes.Msg.Rcode != dns.RcodeNameError {
		t.Fatalf("expected negative cache hit, got %+v", negRes)
	}
}

func TestCacheServeStaleAndPrefetch(t *testing.T) {
	c := New(Options{
		MaxMemoryBytes:    8 * 1024 * 1024,
		MaxTTL:            3600,
		NegativeTTL:       60,
		PrefetchThreshold: 0.5,
		PrefetchMinHits:   2,
		ServeStale:        true,
		StaleMaxAge:       600,
	})

	c.Set("stale.test.", dns.TypeA, dns.ClassINET, false, "", makeAResponse("stale.test.", "1.2.3.4", 2))

	// Force entry expiration directly for deterministic testing without long sleeps.
	h := hashKey("stale.test.", dns.TypeA, dns.ClassINET, false, "")
	sh := &c.shards[h&shardMask]
	sh.mu.Lock()
	e := sh.items[cacheKey{qname: "stale.test.", qtype: dns.TypeA, qclass: dns.ClassINET}]
	e.origTTL = 20
	e.expiresAt = time.Now().Unix() + 5 // within 50% threshold
	sh.mu.Unlock()

	r1 := c.Get("stale.test.", dns.TypeA, dns.ClassINET, false, "", 1)
	if !r1.Hit || r1.Prefetch {
		t.Fatalf("first hit should not prefetch (min hits=2): %+v", r1)
	}
	r2 := c.Get("stale.test.", dns.TypeA, dns.ClassINET, false, "", 2)
	if !r2.Hit || !r2.Prefetch {
		t.Fatalf("second hit should trigger prefetch: %+v", r2)
	}
	r3 := c.Get("stale.test.", dns.TypeA, dns.ClassINET, false, "", 3)
	if r3.Prefetch {
		t.Fatal("prefetch should only fire once per cycle")
	}

	// Expire and test serve-stale
	sh.mu.Lock()
	e.expiresAt = time.Now().Unix() - 10
	sh.mu.Unlock()

	if miss := c.Get("stale.test.", dns.TypeA, dns.ClassINET, false, "", 4); miss.Hit {
		t.Fatal("expired entry should miss fresh Get")
	}
	stale := c.GetStale("stale.test.", dns.TypeA, dns.ClassINET, false, "", 5)
	if !stale.Hit || !stale.Stale {
		t.Fatalf("expected stale hit, got %+v", stale)
	}
}

func TestCacheEvictionAndConcurrency(t *testing.T) {
	c := New(Options{MaxMemoryBytes: 2 * 1024 * 1024})
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 400; i++ {
				name := fmt.Sprintf("host-%d-%d.example.com.", id, i)
				c.Set(name, dns.TypeA, dns.ClassINET, false, "", makeAResponse(name, "10.0.0.1", 120))
				_ = c.Get(name, dns.TypeA, dns.ClassINET, false, "", uint16(i))
			}
		}(g)
	}
	wg.Wait()
	st := c.Stats()
	if st.Entries <= 0 {
		t.Fatalf("expected entries > 0, got %+v", st)
	}
}

func BenchmarkCacheGetHit(b *testing.B) {
	c := New(Options{MaxMemoryBytes: 64 * 1024 * 1024})
	names := make([]string, 1024)
	for i := range names {
		names[i] = fmt.Sprintf("svc-%d.api.example.com.", i)
		c.Set(names[i], dns.TypeA, dns.ClassINET, false, "", makeAResponse(names[i], "198.51.100.1", 300))
	}

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			res := c.Get(names[i&1023], dns.TypeA, dns.ClassINET, false, "", uint16(i))
			if !res.Hit {
				b.Fatal("unexpected miss")
			}
			i++
		}
	})
}

func TestRFC9520FailureCacheGuard(t *testing.T) {
	c := New(Options{
		MaxMemoryBytes: 8 * 1024 * 1024,
		MaxTTL:         3600,
		NegativeTTL:    60,
		FailureTTL:     30,
		ServeStale:     true,
		StaleMaxAge:    600,
	})

	// 1. Failure on empty key is cached and served with EDE metadata; never served as stale.
	if stored := c.SetFailure("broken.example.", dns.TypeA, dns.ClassINET, false, "", dns.RcodeServerFailure, dns.ExtendedErrorCodeCachedError, "upstream timeout"); !stored {
		t.Fatal("expected failure to be stored on empty key")
	}
	res := c.Get("broken.example.", dns.TypeA, dns.ClassINET, false, "", 77)
	if !res.Hit || !res.Failure || res.Msg.Rcode != dns.RcodeServerFailure || res.EDECode != dns.ExtendedErrorCodeCachedError {
		t.Fatalf("expected failure cache hit with EDE, got %+v", res)
	}
	if stale := c.GetStale("broken.example.", dns.TypeA, dns.ClassINET, false, "", 78); stale.Hit {
		t.Fatal("failure entry must never be served via GetStale")
	}

	// 2. Fresh positive entry replaces failure entry cleanly.
	c.Set("broken.example.", dns.TypeA, dns.ClassINET, false, "", makeAResponse("broken.example.", "203.0.113.10", 120))
	if res := c.Get("broken.example.", dns.TypeA, dns.ClassINET, false, "", 79); !res.Hit || res.Failure {
		t.Fatalf("expected fresh positive entry to replace failure, got %+v", res)
	}

	// 3. RFC 9520 guard: SetFailure MUST NOT overwrite a valid entry.
	if stored := c.SetFailure("broken.example.", dns.TypeA, dns.ClassINET, false, "", dns.RcodeServerFailure, dns.ExtendedErrorCodeCachedError, "transient"); stored {
		t.Fatal("SetFailure must NOT overwrite valid cached entry")
	}
	if res := c.Get("broken.example.", dns.TypeA, dns.ClassINET, false, "", 80); !res.Hit || res.Failure {
		t.Fatalf("valid entry was corrupted by SetFailure: %+v", res)
	}

	// 4. RFC 9520 + RFC 8767 guard: SetFailure MUST NOT overwrite a servable-stale entry either.
	h := hashKey("broken.example.", dns.TypeA, dns.ClassINET, false, "")
	sh := &c.shards[h&shardMask]
	sh.mu.Lock()
	sh.items[cacheKey{qname: "broken.example.", qtype: dns.TypeA, qclass: dns.ClassINET}].expiresAt = time.Now().Unix() - 10
	sh.mu.Unlock()

	if stored := c.SetFailure("broken.example.", dns.TypeA, dns.ClassINET, false, "", dns.RcodeServerFailure, dns.ExtendedErrorCodeCachedError, "still down"); stored {
		t.Fatal("SetFailure must NOT overwrite servable-stale entry")
	}
	if stale := c.GetStale("broken.example.", dns.TypeA, dns.ClassINET, false, "", 81); !stale.Hit || !stale.Stale {
		t.Fatalf("servable-stale entry must survive SetFailure, got %+v", stale)
	}
}

func TestStaleCNAMEHijackFix(t *testing.T) {
	c := New(Options{MaxMemoryBytes: 8 * 1024 * 1024, MaxTTL: 3600})

	// Cache a CNAME for app.example.com.
	cnameResp := new(dns.Msg)
	cnameResp.SetQuestion("app.example.com.", dns.TypeCNAME)
	cnameResp.Response = true
	cnameResp.Answer = append(cnameResp.Answer, &dns.CNAME{
		Hdr:    dns.RR_Header{Name: "app.example.com.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300},
		Target: "old.cdn.example.net.",
	})
	c.Set("app.example.com.", dns.TypeCNAME, dns.ClassINET, false, "", cnameResp)
	if hit := c.Get("app.example.com.", dns.TypeCNAME, dns.ClassINET, false, "", 1); !hit.Hit {
		t.Fatal("expected CNAME hit before migration")
	}

	// Domain migrates directly to an A record (no CNAME in Answer) -> stale CNAME MUST be evicted.
	c.Set("app.example.com.", dns.TypeA, dns.ClassINET, false, "", makeAResponse("app.example.com.", "198.51.100.5", 300))
	if staleCN := c.Get("app.example.com.", dns.TypeCNAME, dns.ClassINET, false, "", 2); staleCN.Hit {
		t.Fatalf("stale CNAME was not purged after fresh direct A write: %+v", staleCN)
	}
	if freshA := c.Get("app.example.com.", dns.TypeA, dns.ClassINET, false, "", 3); !freshA.Hit {
		t.Fatal("expected fresh A hit to remain cached")
	}

	// Reverse direction: domain migrates back to a CNAME -> stale direct A without CNAME MUST be evicted.
	c.Set("app.example.com.", dns.TypeCNAME, dns.ClassINET, false, "", cnameResp)
	if staleA := c.Get("app.example.com.", dns.TypeA, dns.ClassINET, false, "", 4); staleA.Hit {
		t.Fatalf("stale direct A was not purged after fresh CNAME write: %+v", staleA)
	}
}
