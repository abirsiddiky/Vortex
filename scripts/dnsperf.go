//go:build ignore

// dnsperf-style high-throughput load tester for Vortex DNS.
// Usage: go run scripts/dnsperf.go -server 127.0.0.1:5353 -domains example.com,api.corp.internal -workers 16 -duration 10s
package main

import (
	"flag"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

func main() {
	serverAddr := flag.String("server", "127.0.0.1:5353", "Target DNS server host:port")
	proto := flag.String("proto", "udp", "Protocol: udp or tcp")
	domainsFlag := flag.String("domains", "example.com,cloudflare.com,google.com", "Comma-separated domains to query")
	qtypeFlag := flag.String("type", "A", "Query record type (A, AAAA, MX, TXT, NS)")
	workers := flag.Int("workers", 16, "Number of concurrent worker goroutines")
	duration := flag.Duration("duration", 10*time.Second, "Benchmark duration")
	flag.Parse()

	qtype := dns.StringToType[strings.ToUpper(*qtypeFlag)]
	if qtype == 0 {
		qtype = dns.TypeA
	}
	rawDomains := strings.Split(*domainsFlag, ",")
	queries := make([][]byte, 0, len(rawDomains))
	for _, d := range rawDomains {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(d), qtype)
		m.RecursionDesired = true
		wire, err := m.Pack()
		if err == nil {
			queries = append(queries, wire)
		}
	}
	if len(queries) == 0 {
		panic("no valid domains provided")
	}

	fmt.Printf("Vortex dnsperf: target=%s proto=%s workers=%d duration=%s domains=%d\n",
		*serverAddr, *proto, *workers, *duration, len(queries))

	var sent, okCount, errCount atomic.Uint64
	var latMu sync.Mutex
	latSamples := make([]float64, 0, 100000)

	deadline := time.Now().Add(*duration)
	start := time.Now()
	var wg sync.WaitGroup

	for w := 0; w < *workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			conn, err := net.DialTimeout(*proto, *serverAddr, 3*time.Second)
			if err != nil {
				errCount.Add(1)
				return
			}
			defer conn.Close()

			buf := make([]byte, 4096)
			localLats := make([]float64, 0, 4096)
			i := workerID

			for time.Now().Before(deadline) {
				payload := queries[i%len(queries)]
				i++
				sent.Add(1)
				qStart := time.Now()
				_ = conn.SetDeadline(qStart.Add(2 * time.Second))

				var writeErr, readErr error
				if *proto == "tcp" {
					frame := make([]byte, 2+len(payload))
					frame[0] = byte(len(payload) >> 8)
					frame[1] = byte(len(payload))
					copy(frame[2:], payload)
					_, writeErr = conn.Write(frame)
					if writeErr == nil {
						_, readErr = conn.Read(buf)
					}
				} else {
					_, writeErr = conn.Write(payload)
					if writeErr == nil {
						_, readErr = conn.Read(buf)
					}
				}

				if writeErr != nil || readErr != nil {
					errCount.Add(1)
					continue
				}
				okCount.Add(1)
				if i&15 == 0 { // sample 1/16 latencies to keep load generator overhead tiny
					localLats = append(localLats, float64(time.Since(qStart).Microseconds())/1000.0)
				}
			}

			latMu.Lock()
			latSamples = append(latSamples, localLats...)
			latMu.Unlock()
		}(w)
	}

	wg.Wait()
	elapsed := time.Since(start).Seconds()
	total := okCount.Load()
	qps := float64(total) / elapsed

	sort.Float64s(latSamples)
	pct := func(p float64) float64 {
		if len(latSamples) == 0 {
			return 0
		}
		idx := int(float64(len(latSamples)-1) * p)
		return latSamples[idx]
	}

	fmt.Printf("\n--- Results ---\n")
	fmt.Printf("Elapsed:     %.2fs\n", elapsed)
	fmt.Printf("Sent:        %d\n", sent.Load())
	fmt.Printf("Completed:   %d (errors: %d)\n", total, errCount.Load())
	fmt.Printf("Throughput:  %.1f QPS\n", qps)
	fmt.Printf("Latency ms:  p50=%.3f  p95=%.3f  p99=%.3f\n", pct(0.50), pct(0.95), pct(0.99))
}
