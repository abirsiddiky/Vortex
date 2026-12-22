# Vortex DNS

**Vortex** is a high-performance, single-binary DNS server written in Go that combines the best traits of four industry-leading DNS platforms:

- **AdGuard Home** — Single static binary, tiny memory footprint, embedded Angular web UI (`go:embed`), encrypted DoH / DoT / DoQ listeners and upstreams.
- **Pi-hole** — Realtime query stream over WebSocket (with SSE fallback), live QPS sparklines, blocked %, top domains/blocked/clients/upstreams, blocklist subscriptions, allowlists, regex & wildcard rules.
- **Technitium DNS** — Full authoritative DNS server (primary/secondary zones, SOA/NS/A/AAAA/CNAME/MX/TXT/SRV/CAA/PTR, wildcards, split-horizon views, AXFR/IXFR, NOTIFY, BIND import/export, online ECDSA P-256 DNSSEC signing) **and** recursive/forwarding resolver.
- **PowerDNS** — Clean separation of authoritative and recursor roles, pluggable `ZoneStore`/`ConfigStore` interfaces (pure-Go SQLite default; PostgreSQL/MySQL drop-in ready), OpenAPI 3 REST API, and primary → replica clustering over an HMAC-SHA256 signed channel.

---

## Architecture & Query Pipeline

```text
                      ┌─────────────────────────────────────────────────────┐
                      │                Vortex Single Binary                 │
                      │                                                     │
  UDP (SO_REUSEPORT) ─┼─┐                                                   │
  TCP (53 / AXFR)    ─┼─┤   ┌───────────────────────────────────────────┐   │
  DoT (TLS 853)      ─┼─┼──▶│             DNS Query Pipeline            │   │
  DoH (HTTPS 443)    ─┼─┤   │                                           │   │
  DoQ (QUIC 853)     ─┼─┘   │  1. Client ACL (Allow/Deny CIDR)          │   │
                      │     │  2. Rate Limit + UDP ANY Guard            │   │
                      │     │  3. Filter Engine (128-bit O(labels) set) │   │
                      │     │     • Allowlist > Parental > Blocklists   │   │
                      │     │     • Safe Search & Per-Client Policies   │   │
                      │     │  4. Authoritative Engine (Split-Horizon)  │   │
                      │     │     • Primary/Secondary, Wildcards,       │   │
                      │     │       AXFR/IXFR, NOTIFY, ECDSA P-256      │   │
                      │     │  5. 256-Shard LRU Cache                   │   │
                      │     │     • Negative Cache, Prefetch, Stale     │   │
                      │     │  6. Resolver (Singleflight Coalescing)    │   │
                      │     │     • Recursive (Root Hints + QNAME Min)  │   │
                      │     │     • Forwarder (UDP/TCP/DoT/DoH/DoQ)     │   │
                      │     │     • CNAME Cloaking + Rebinding Check    │   │
                      │     │     • Response Rate Limiting (RRL)        │   │
                      │     └─────────────────────┬─────────────────────┘   │
                      │                           │                         │
                      │            ┌──────────────┼──────────────┐          │
                      │            ▼              ▼              ▼          │
                      │   ┌──────────────┐ ┌────────────┐ ┌──────────────┐  │
                      │   │ Stats & Ring │ │  SQLite /  │ │   Cluster    │  │
                      │   │ Buffer + Prom│ │ ZoneStore  │ │ Primary↔Repl │  │
                      │   └──────┬───────┘ └────────────┘ └──────────────┘  │
                      │          ▼                                          │
                      │   ┌─────────────────────────────────────────────┐   │
                      │   │ REST API v1 + WebSocket/SSE + Embedded UI   │   │
                      │   └─────────────────────────────────────────────┘   │
                      └─────────────────────────────────────────────────────┘
```

---

## Quick Start

### 1. Build from Source

Requirements: Go 1.23+, Node.js 22+ (only needed to rebuild the embedded Angular UI).

```bash
# Build Angular UI + static Go binary
make all

# Or build the Go binary directly (uses already-built embedded UI in internal/web/dist)
make build
```

### 2. Validate Config & Run

```bash
./bin/vortex check-config -c vortex.yaml
./bin/vortex serve -c vortex.yaml
```

Open the Web UI at `http://localhost:8080` (default credentials: `admin` / `vortex-change-me`).

Test DNS resolution:

```bash
dig @127.0.0.1 -p 5353 example.com A
```

### 3. Docker Compose (Primary + Replica Cluster)

```bash
cd deploy
docker compose up --build -d
```

- Primary Web UI: `http://localhost:8080` (DNS on port `53`)
- Replica Web UI: `http://localhost:8081` (DNS on port `5354`)

### 4. Systemd Installation (Linux)

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin vortex
sudo mkdir -p /etc/vortex /var/lib/vortex
sudo chown -R vortex:vortex /var/lib/vortex
sudo cp bin/vortex /usr/local/bin/vortex
sudo cp vortex.yaml /etc/vortex/vortex.yaml
sudo cp deploy/vortex.service /etc/systemd/system/vortex.service
sudo systemctl daemon-reload
sudo systemctl enable --now vortex
```

---

## CLI Reference

```bash
vortex serve -c /etc/vortex/vortex.yaml [--listen-udp :53] [--listen-tcp :53] [--api-listen :8080]
vortex check-config -c /etc/vortex/vortex.yaml
vortex zone import -c /etc/vortex/vortex.yaml --origin example.com. ./example.com.zone
vortex zone export -c /etc/vortex/vortex.yaml example.com. > backup.zone
vortex user add -c /etc/vortex/vortex.yaml --password "StrongPassword123!" --role admin ops
vortex version
```

Hot-reload configuration, zones, and blocklists without dropping queries:

```bash
sudo systemctl reload vortex   # or: kill -HUP $(pidof vortex)
```

---

## REST API Examples

Full OpenAPI 3.0.3 schema is served at `GET /api/v1/openapi.json`.

### Authenticate (JWT)

```bash
TOKEN=$(curl -s -X POST http://localhost:8080/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"vortex-change-me"}' | jq -r .token)
```

### Create an Authoritative Zone with Online DNSSEC (ECDSA P-256)

```bash
curl -s -X POST http://localhost:8080/api/v1/zones \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"home.lan.","type":"primary","dnssec_enabled":true}'
```

### Add an A Record (auto-increments SOA serial & triggers NOTIFY)

```bash
curl -s -X POST http://localhost:8080/api/v1/zones/1/records \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"nas","type":"A","ttl":300,"value":"192.168.1.50"}'
```

### Add a Wildcard Block Rule

```bash
curl -s -X POST http://localhost:8080/api/v1/filter/rules \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"action":"block","pattern":"telemetry.example.com","match_type":"wildcard","enabled":true}'
```

### Flush Cache & Fetch Live Summary

```bash
curl -s -X POST http://localhost:8080/api/v1/cache/flush \
  -H "Authorization: Bearer $TOKEN" -d '{}'

curl -s http://localhost:8080/api/v1/stats/summary \
  -H "Authorization: Bearer $TOKEN" | jq .
```

### Prometheus Metrics & Health Probes

```bash
curl -s http://localhost:8080/healthz
curl -s http://localhost:8080/readyz
curl -s http://localhost:8080/metrics
```

---

## Testing & Benchmarks

```bash
# Static analysis & race detector
make vet
make test

# Go microbenchmarks (cache, filter, full query pipeline)
make bench

# Live UDP/TCP load test (dnsperf-style)
go run scripts/dnsperf.go -server 127.0.0.1:5353 -workers 16 -duration 10s
```

### Benchmark Results (Measured & Template)

Measured on Intel Core i5-6500T @ 2.50 GHz (4 cores, Go 1.27, Windows/amd64):

| Benchmark | Hardware / Cores | ns/op | Throughput (ops/sec) | B/op | allocs/op |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `BenchmarkCacheGetHit` (RRset LRU) | i5-6500T (4 cores) | 243.9 ns/op | ~4,100,000 (~1.02M/core) | 264 B/op | 5 allocs/op |
| `BenchmarkPacketCacheGetWire` (Wire `TryRLock`) | i5-6500T (4 cores) | **88.43 ns/op** | **~11,310,000 (~2.83M/core)** | **0 B/op** | **0 allocs/op** |
| `BenchmarkFilterCheck100K` | i5-6500T (4 cores) | 181.3 ns/op | ~5,516,000 | 0 B/op | 0 allocs/op |
| `BenchmarkPipelineCachedHit` (legacy `dns.Msg`) | i5-6500T (4 cores) | 1,166 ns/op | ~858,000 (~214k/core) | 256 B/op | 5 allocs/op |
| `BenchmarkPipelineMsgToWireCachedHit` (UDP/TCP/DoT wire) | i5-6500T (4 cores) | **562.0 ns/op** | **~1,779,000 (~445k/core)** | **0 B/op** | **0 allocs/op** |
| `BenchmarkPipelineWireCachedHit` (DoH/DoQ raw wire) | i5-6500T (4 cores) | **677.9 ns/op** | **~1,475,000 (~369k/core)** | 256 B/op | 1 allocs/op |
| `dnsperf.go` UDP Cached (16 workers) | _run `make loadtest`_ | — | — | — | — |
