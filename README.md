# Vortex DNS

**Vortex** is a fast, single-binary DNS server written in Go (`CGO_ENABLED=0`) that combines the strongest architectural ideas from AdGuard Home, Pi-hole, Technitium DNS, and PowerDNS into one lightweight, self-contained binary for Linux and FreeBSD.

- **AdGuard Home traits** — Single static binary, embedded Angular 22 control plane (`go:embed`), DoH / DoT / DoQ listeners and encrypted upstreams, curated one-click blocklist catalog, 39 one-click blocked services (global + per-client), `$important` / `$badfilter` / `$dnsrewrite` rule modifiers, and automatic HTTPS/DoH/DoT setup with Caddy.
- **Pi-hole traits** — Realtime Query River and live query log over WebSocket (with SSE fallback), persistent SQLite query log (`querylog.db`) with fast filtering & retention, live QPS sparklines, cache hit ratio, top domains / blocked / clients / upstreams, and per-client/group filtering policies.
- **Technitium DNS traits** — Full authoritative DNS engine (Primary, Secondary, Stub, Forwarder, and Catalog zones; SOA/NS/A/AAAA/CNAME/DNAME/MX/TXT/SRV/CAA/PTR; wildcards & ENT handling; split-horizon views; AXFR/IXFR + TSIG + NOTIFY + RFC 2136 Dynamic DNS updates; BIND zone import/export; online ECDSA P-256 DNSSEC signing with NSEC & NSEC3) **plus** an iterative root-hints recursive resolver with full RFC 4035 DNSSEC validation.
- **PowerDNS traits** — Lock-free wire-level **Packet Cache** (`0 B/op`, `0 allocs/op`) ahead of the 256-shard RRset cache, nameserver EWMA speed cache + failure throttling, pluggable `ZoneStore` / `ConfigStore` interfaces (pure-Go SQLite default; PostgreSQL/MySQL drop-in ready), OpenAPI 3 REST API, and primary → replica clustering over an HMAC-SHA256 signed replication channel.

---

## One-Line Production Install

Vortex ships with a strict POSIX `sh` installer and manifest-driven uninstaller tested across **Alpine Linux 3.19** (OpenRC / musl), **Rocky Linux 9** (systemd / firewalld / SELinux enforcing), **Debian 13 (trixie)** / Ubuntu (systemd / apt / ufw / systemd-resolved), and **FreeBSD 15.0-RELEASE** (rc.d / pkg / pf / `mac_portacl`).

### Linux (Alpine, Rocky, Debian, Ubuntu, Arch)
```sh
curl -fsSL https://raw.githubusercontent.com/abirsiddiky/Vortex/main/install/install.sh | sh
```
*(On minimal Alpine without `curl`: `wget -qO- https://raw.githubusercontent.com/abirsiddiky/Vortex/main/install/install.sh | sh`)*

### FreeBSD 15.0+
```sh
fetch -o - https://raw.githubusercontent.com/abirsiddiky/Vortex/main/install/install.sh | sh
```

### Non-Interactive Install (Automatic HTTPS Admin UI + DoH + DoT via Caddy)
```sh
curl -fsSL https://raw.githubusercontent.com/abirsiddiky/Vortex/main/install/install.sh | sh -s -- \
  --hostname=dns.example.com \
  --mode=recursive \
  --admin-user=admin \
  --yes
```

What the installer configures automatically:
- Downloads the matching static `CGO_ENABLED=0` binary from GitHub Releases and verifies its SHA-256 checksum.
- Detects port `53` conflicts cleanly (`systemd-resolved` stub drop-in, FreeBSD `local_unbound`, never kills unknown services silently).
- Optionally installs and configures **Caddy** with an isolated `vortex.d/vortex.caddy` snippet for automatic Let's Encrypt TLS, `h2c` DoH (`/dns-query`), HTTPS Admin UI + WebSocket, and a 12-hour `sync-cert.sh` job that syncs certificates to Vortex's native DoT (`:853`) listener and reloads via `SIGHUP`.
- Creates an unprivileged `vortex` user, hardened service unit (`systemd` / OpenRC / FreeBSD `rc.d` + `mac_portacl`), SELinux labels/booleans on Rocky 9, and firewall rules (`firewalld` / `ufw` / `pf`).
- Records every change to an install manifest so `sudo vortex-uninstall` cleanly removes Vortex and restores pre-existing system configuration.

See [install/README.md](install/README.md) for all CLI flags and ports, and [install/TESTING.md](install/TESTING.md) for the cross-OS verification matrix.

---

## Architecture & Query Pipeline

```text
                      ┌─────────────────────────────────────────────────────┐
                      │                Vortex Single Binary                 │
                      │                                                     │
  UDP (SO_REUSEPORT) ─┼─┐                                                   │
  TCP (53 / AXFR)    ─┼─┤   ┌───────────────────────────────────────────┐   │
  DoT (TLS 853)      ─┼─┼──▶│             DNS Query Pipeline            │   │
  DoH (h2c / HTTPS)  ─┼─┤   │                                           │   │
  DoQ (QUIC 853)     ─┼─┘   │  1. Client ACL (Allow/Deny CIDR)          │   │
                      │     │  2. Per-IP Rate Limit + UDP ANY Guard     │   │
                      │     │  3. Wire Packet Cache (TryRLock, 0 alloc) │   │
                      │     │  4. Filter Engine (128-bit O(labels) set) │   │
                      │     │     • $important Allow > Rewrites >       │   │
                      │     │       Blocked Services > Blocklists       │   │
                      │     │     • Safe Search & Per-Client Policies   │   │
                      │     │  5. Authoritative Engine (Split-Horizon)  │   │
                      │     │     • Primary / Secondary / Stub /        │   │
                      │     │       Forwarder / Catalog Zones           │   │
                      │     │     • Wildcards, ENT, DNAME, TSIG, DDNS   │   │
                      │     │     • Online ECDSA P-256 (NSEC / NSEC3)   │   │
                      │     │  6. 256-Shard RRset LRU Cache             │   │
                      │     │     • Negative Cache, Prefetch, Stale     │   │
                      │     │  7. Resolver (Singleflight Coalescing)    │   │
                      │     │     • Recursive (Root Hints, QNAME Min,   │   │
                      │     │       NS Speed Cache, RFC 4035 DNSSEC)    │   │
                      │     │     • Forwarder (UDP/TCP/DoT/DoH/DoQ,     │   │
                      │     │       Conditional & Per-Client Upstreams) │   │
                      │     │     • CNAME Cloaking + Rebinding + RRL    │   │
                      │     └─────────────────────┬─────────────────────┘   │
                      │                           │                         │
                      │            ┌──────────────┼──────────────┐          │
                      │            ▼              ▼              ▼          │
                      │   ┌──────────────┐ ┌────────────┐ ┌──────────────┐  │
                      │   │ Stats, Ring  │ │  SQLite /  │ │   Cluster    │  │
                      │   │ querylog.db  │ │ ZoneStore  │ │ Primary↔Repl │  │
                      │   │ + Prometheus │ └────────────┘ └──────────────┘  │
                      │   └──────┬───────┘                                  │
                      │          ▼                                          │
                      │   ┌─────────────────────────────────────────────┐   │
                      │   │ REST API v1 + WebSocket/SSE + Embedded UI   │   │
                      │   └─────────────────────────────────────────────┘   │
                      └─────────────────────────────────────────────────────┘
```

---

## Quick Start (Build from Source & Docker)

### 1. Build from Source

Requirements: Go 1.23+, Node.js 22+ (only required if modifying the Angular UI under `web/ui/`).

```bash
# Build Angular UI + static Go binary
make all

# Or build the Go binary directly (uses already-built embedded UI in internal/web/dist)
make build
```

### 2. Configure, Validate & Run Locally

```bash
cp vortex.example.yaml vortex.yaml
./bin/vortex check-config -c vortex.yaml

# Create an admin user safely without storing a plaintext password in vortex.yaml
printf '%s\n' 'MyStrongAdminPass123!' | ./bin/vortex user add -c vortex.yaml --username admin --role admin --password-stdin

./bin/vortex serve -c vortex.yaml
```

Open the Web UI at `http://localhost:8080` and test DNS resolution:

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

---

## CLI Reference

```bash
vortex serve -c /etc/vortex/vortex.yaml [--listen-udp :53] [--listen-tcp :53] [--api-listen :8080]
vortex check-config -c /etc/vortex/vortex.yaml
vortex zone import -c /etc/vortex/vortex.yaml --origin example.com. ./example.com.zone
vortex zone export -c /etc/vortex/vortex.yaml example.com. > backup.zone
printf '%s\n' 'StrongPassword123!' | vortex user add -c /etc/vortex/vortex.yaml --username ops --role admin --password-stdin
vortex version
```

Hot-reload configuration, TLS certificates, zones, and blocklists without dropping queries:

```bash
sudo systemctl reload vortex   # systemd (Rocky / Debian / Ubuntu)
sudo rc-service vortex reload  # OpenRC (Alpine)
sudo service vortex reload     # rc.d (FreeBSD)
```

---

## REST API Examples

Full OpenAPI 3.0.3 schema is served at `GET /api/v1/openapi.json`.

### Authenticate (JWT)

```bash
TOKEN=$(curl -s -X POST http://localhost:8080/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"MyStrongAdminPass123!"}' | jq -r .token)
```

### Create an Authoritative Zone with Online DNSSEC (ECDSA P-256)

```bash
curl -s -X POST http://localhost:8080/api/v1/zones \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"home.lan.","type":"primary","dnssec_enabled":true}'
```

### Add an A Record (Auto-Increments SOA Serial & Triggers NOTIFY)

```bash
curl -s -X POST http://localhost:8080/api/v1/zones/1/records \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"nas","type":"A","ttl":300,"value":"192.168.1.50"}'
```

### Subscribe to a Curated Blocklist or Block Services

```bash
# List curated blocklist catalog (AdGuard, HaGeZi, OISD, StevenBlack, etc.)
curl -s http://localhost:8080/api/v1/filter/catalog \
  -H "Authorization: Bearer $TOKEN" | jq '.[].id'

# Block specific services globally (e.g. tiktok, facebook)
curl -s -X PUT http://localhost:8080/api/v1/filter/services \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"service_ids":["tiktok","facebook"]}'
```

### Flush Cache, Query Live Stats & Health Probes

```bash
curl -s -X POST http://localhost:8080/api/v1/cache/flush \
  -H "Authorization: Bearer $TOKEN" -d '{}'

curl -s http://localhost:8080/api/v1/stats/summary \
  -H "Authorization: Bearer $TOKEN" | jq .

curl -s http://localhost:8080/healthz
curl -s http://localhost:8080/readyz
curl -s http://localhost:8080/metrics
```

---

## CI, Releases & Supported Binaries

- **CI** ([.github/workflows/ci.yml](.github/workflows/ci.yml)): Runs `go vet ./...`, `go test -race -count=1 ./...`, `shellcheck -s sh` + `checkbashisms -f -p` + `dash -n` on `install/*.sh`, and a 5-target static build matrix on every push and PR to `main`.
- **Releases** ([.github/workflows/release.yml](.github/workflows/release.yml)): Pushing a `v*` tag builds the embedded Angular UI, cross-compiles static `CGO_ENABLED=0` binaries + `.sha256` checksums, and publishes a GitHub Release:
  - `vortex_linux_amd64`
  - `vortex_linux_arm64`
  - `vortex_linux_armv7`
  - `vortex_freebsd_amd64`
  - `vortex_freebsd_arm64`

---

## Testing & Benchmarks

```bash
# Static analysis & race detector
make vet
make test

# Go microbenchmarks (cache, packet cache, filter, full query pipeline)
make bench

# Live UDP/TCP load test (dnsperf-style)
go run scripts/dnsperf.go -server 127.0.0.1:5353 -workers 16 -duration 10s
```

### Benchmark Results

Measured on Intel Core i5-6500T @ 2.50 GHz (4 cores, Go 1.27, `windows/amd64`):

| Benchmark | Hardware / Cores | ns/op | Throughput (ops/sec) | B/op | allocs/op |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `BenchmarkCacheGetHit` (RRset LRU) | i5-6500T (4 cores) | 243.9 ns/op | ~4,100,000 (~1.02M/core) | 264 B/op | 5 allocs/op |
| `BenchmarkPacketCacheGetWire` (Wire `TryRLock`) | i5-6500T (4 cores) | **88.43 ns/op** | **~11,310,000 (~2.83M/core)** | **0 B/op** | **0 allocs/op** |
| `BenchmarkFilterCheck100K` | i5-6500T (4 cores) | 181.3 ns/op | ~5,516,000 | 0 B/op | 0 allocs/op |
| `BenchmarkPipelineCachedHit` (legacy `dns.Msg`) | i5-6500T (4 cores) | 1,166 ns/op | ~858,000 (~214k/core) | 256 B/op | 5 allocs/op |
| `BenchmarkPipelineMsgToWireCachedHit` (UDP/TCP/DoT wire) | i5-6500T (4 cores) | **562.0 ns/op** | **~1,779,000 (~445k/core)** | **0 B/op** | **0 allocs/op** |
| `BenchmarkPipelineWireCachedHit` (DoH/DoQ raw wire) | i5-6500T (4 cores) | **677.9 ns/op** | **~1,475,000 (~369k/core)** | 256 B/op | 1 allocs/op |
| `dnsperf.go` UDP Cached (16 workers) | _run `make loadtest`_ | — | — | — | — |

---

## Documentation

- [install/README.md](install/README.md) — Installer flags, port matrix, and uninstall guide
- [install/TESTING.md](install/TESTING.md) — Cross-OS test matrix (Alpine, Rocky, Debian, FreeBSD)
- [vortex.example.yaml](vortex.example.yaml) — Fully commented configuration reference
- [docs/VORTEX_CURRENT_STATE.md](docs/VORTEX_CURRENT_STATE.md) — Internal architecture, schema, and API overview
- [docs/GAP_ANALYSIS.md](docs/GAP_ANALYSIS.md) — Comparative design roadmap against AdGuard Home, Pi-hole, Technitium, and PowerDNS
