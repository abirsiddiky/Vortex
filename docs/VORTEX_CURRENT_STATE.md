# Vortex DNS — Current State Audit (Phase 0)

Generated directly from the Vortex repository at `c:\Users\Abir Siddiky\Desktop\Vortex`.

---

## 1. Package Inventory

| Package | Files | Responsibilities |
| :--- | :--- | :--- |
| `cmd/vortex` | `main.go`, `reload_unix.go`, `reload_windows.go` | Cobra CLI (`serve`, `check-config`, `zone import`, `zone export`, `user add`, `version`), subsystem wiring, graceful shutdown, `SIGHUP` hot-reload on Unix. |
| `internal/config` | `config.go`, `config_test.go` | YAML config loader (`vortex.yaml`), `VORTEX_*` env overrides, strict validation, secret redaction (`Redacted()`), custom `Duration` YAML/JSON type. |
| `internal/store` | `store.go`, `sqlite.go`, `sqlite_test.go` | Pluggable `ZoneStore` and `ConfigStore` interfaces + pure-Go SQLite (`modernc.org/sqlite`) implementation in WAL mode with 19 tables (incl. `tsig_keys`, `filter_groups`, `WITHOUT ROWID` junctions, `dns_rewrites`, `timeseries_rollups`). |
| `internal/cache` | `cache.go`, `packet_cache.go`, `cache_test.go`, `packet_cache_test.go` | 256-shard LRU DNS cache (TTL-aware, negative caching, RFC 9520 guarded failure caching, stale-CNAME hijack purge, prefetch, RFC 8767 serve-stale) + integrated 256-shard non-blocking (`TryRLock`) FIFO wire-bytes `PacketCache` (in-place TxID/RD/0x20/TTL patching, EDNS cookie-agnostic hashing, ECS/NSID/TSIG bypass). |
| `internal/filter` | `trie.go`, `lists.go`, `filter.go`, `filter_test.go`, `p9_test.go`, `p10_test.go` | Lock-free `atomic.Pointer[snapshot]` filter engine; 128-bit open-addressed `DomainSet` with lazily allocated 4-byte packed rule provenance (O(labels) suffix lookup, 0 allocs); hosts/domains/adblock parser with `$important`, `$badfilter`, `$dnsrewrite`, `$dnstype`, and `$client` modifiers; lightweight DNS rewrites (exact > wildcard + 4-hop CNAME loop guard); many-to-many `filter_groups` (protected Default group `0`); allowlist & blocklist remote subscriptions (`list_type = allow|block`) with hardened conditional HTTP ingestion (`ETag`/`If-Modified-Since`/304, SHA-256 diff, HTML/XML/binary rejection, cached fallback, bootstrap-dialer self-block bypass, ±15% jittered auto-updater); Safe Search CNAME rewrites; CNAME + HTTPS/SVCB `Target`/`SVCBIPv4Hint`/`SVCBIPv6Hint` cloaking checks. |
| `internal/authority` | `authority.go`, `dnssec.go`, `tsig.go`, `transfer.go`, `special_zones.go`, `bind.go`, `authority_test.go`, `dnssec_test.go`, `p6_test.go`, `p7_test.go`, `p8_test.go` | Lock-free `atomic.Pointer[authSnapshot]` authoritative server; primary/secondary zones; built-in RFC 6303/6761/7686 local zones; split-horizon views by client CIDR; SOA/NS/A/AAAA/CNAME/DNAME/DS/MX/TXT/SRV/CAA/PTR/DNSKEY/NSEC3PARAM + apex ANAME/ALIAS flattening; RFC 4592 wildcards & O(1) materialized ENTs; dual-pointer NS zone cuts (referrals, glue, parent-side DS); in-zone CNAME/DNAME chasing (`YXDOMAIN` >255B); SOA serial auto-increment (`YYYYMMDDnn`) + condensed IXFR journal; RFC 8945 TSIG-authenticated AXFR/IXFR/NOTIFY (with §5.3 truncation); RFC 7314 EDNS EXPIRE + secondary expiry (`IsActive = false` → `SERVFAIL`); BIND import/export; pre-computed incremental ECDSA P-256 DNSSEC signing (`RRSIG` + canonical `NSEC` or RFC 5155 `NSEC3`) with background final-1/3 signature auto-refresh. |
| `internal/resolver` | `resolver.go`, `upstream.go`, `bootstrap.go`, `conditional.go`, `client_upstreams.go`, `ede.go`, `recursive.go`, `ns_cache.go`, `throttle.go`, `root_hints.go`, `dnssec_validate.go`, `resolver_test.go`, `recursive_test.go`, `routing_test.go`, `p4_test.go` | Forwarding (UDP/TCP/DoT/DoH + pooled-QUIC DoQ) + dynamic parallel caching bootstrap DNS + O(labels) conditional domain upstreams (AdGuard `[/domain/]addr` & structured priority tiers) + fallback upstreams + lazy per-client `CustomUpstreams` pools + RFC 8914 EDE helpers + production iterative recursive resolver with delegation/glue cache (`PARENT_NS` vs `CHILD_NS` + prefetch grace reuse), lazy `DecayingSpeedTable`, granular `ThrottleTable`, 2-pass bailiwick sanitization, saved parent-NS fallback, hardened RFC 9156 QNAME min, singleflight coalescing, 0x20, ECS, and root-anchor DS→DNSKEY DNSSEC chain validation. |
| `internal/security` | `security.go`, `tls_reload.go`, `security_test.go`, `tls_reload_test.go` | Client CIDR allow/deny ACL, 64-shard per-IP token-bucket rate limiter, 64-shard Response Rate Limiting (RRL) with `slip` truncation and silent drop, UDP `ANY` refusal, DNS rebinding protection for RFC1918/loopback/CGNAT/ULA IPs, `fsnotify`-backed zero-downtime `CertReloader` for DoT/DoH/DoQ/API TLS. |
| `internal/stats` | `stats.go`, `querylog_store.go`, `metrics.go`, `stats_test.go`, `p11_test.go`, `p12_test.go` | Lock-free atomic counters & 60s QPS ring on caller goroutine; 16384-slot channel + single batched (64-event) background aggregator goroutine owning ring-buffer query log, top-N maps (with hourly bounded top-100 truncation), `query_types`/`protocols`/`rcodes` breakdowns, Prometheus `/metrics` (incl. `vortex_stats_dropped_events_total`), WS/SSE fan-out, multi-granularity `1m`/`1h`/`1d` SQLite time-series rollups, and dedicated WAL-mode `querylog.db` (`ql_domains`, `ql_clients`, `ql_upstreams`, `query_log`) with async 500ms/500-row batched commits, keyset cursor pagination (`before_id`/`since`/`until`), rule provenance, and chunked retention pruning (`50000` rows/chunk). |
| `internal/server` | `server.go`, `pipeline.go`, `clientid.go`, `doh.go`, `doq.go`, `reuseport_linux.go`, `reuseport_other.go`, `pipeline_test.go`, `p8_test.go` | Multi-listener DNS server (UDP with `SO_REUSEPORT` on Linux, TCP, DoT, DoH RFC 8484 with `/dns-query/{ClientID}`, DoQ RFC 9250) with `fsnotify` TLS cert hot-reload, DoH/DoT/DoQ `ClientID` extraction, `QR=1` drop, silent UDP ACL drop, glue strip before UDP `TC=1`, 85% overload shedding, AXFR/IXFR & NOTIFY routing, `sync.Pool` for `dns.Msg`/buffers, bounded `inflightSem` backpressure, 6-stage query pipeline with per-client custom-upstream cache isolation. |
| `internal/cluster` | `cluster.go`, `cluster_test.go` | Primary/replica cluster manager; HMAC-SHA256 signed HTTP/HTTPS replication (`X-Vortex-Node-ID`, `X-Vortex-Timestamp`, `X-Vortex-Signature`, 5m replay window); full snapshot export/apply + replica reload callback; heartbeats & node liveness grading. |
| `internal/api` | `api.go`, `auth.go`, `handlers_zones.go`, `handlers_filter.go`, `handlers_stats.go`, `handlers_admin.go`, `websocket.go`, `openapi.go`, `api_test.go` | REST API v1 (`net/http` Go 1.22+ patterns), bcrypt + JWT + SHA-256 `vtx_` API tokens, WebSocket (`nhooyr.io/websocket`) + SSE fallback, OpenAPI 3.0.3 spec, CORS, TLS + ACME `autocert`, `/healthz`, `/readyz`, `/metrics`, mounted `/dns-query` DoH, embedded SPA fallback. |
| `internal/web` | `embed.go`, `dist/` | `go:embed all:dist` serving the compiled Angular 22 SPA with `index.html` fallback and immutable asset caching. |
| `web/ui` | Angular 22.3 + Chart.js 4.6 | Control plane with dark/light matte graphite tokens (`styles.scss`), live WebSocket Query River, unified Stat Band, asymmetric QPS + Upstream response charts, Query Log, Zones, Filtering, Clients, Upstreams, Cluster, Settings. |
| `scripts` | `dnsperf.go` | Standalone multi-worker UDP/TCP DNS load generator with QPS and p50/p95/p99 latency reporting. |

---

## 2. Query Pipeline Order (`internal/server/pipeline.go`)

```
Incoming DNS Request (UDP / TCP / DoT / DoH / DoQ)
  │  (Special opcodes: NOTIFY → authority.HandleNotify; AXFR/IXFR over TCP/DoT → authority.HandleTransfer)
  ▼
[0] Backpressure semaphore (`inflightSem`, returns SERVFAIL when saturated)
  ▼
[1] Client ACL (`Guard.CheckACL`: deny_cidrs > allow_cidrs; returns REFUSED)
  ▼
[2] Rate Limit & Amplification Guard (`Guard.AllowQuery` per-IP token bucket + `Guard.ShouldRefuseAnyUDP`; returns REFUSED)
  ▼
[3] Filter Engine (`Filter.Check`: client bypass → Safe Search → group allow → global allow → parental → group block → global block)
      • Block → synthetic response (`zero_ip`, `nxdomain`, `refused`, `custom_ip`) → RRL → reply
      • Safe Search → synthetic CNAME (+ A/AAAA resolution) → RRL → reply
  ▼
[4] Authoritative Zones (`Authority.MatchView` → `Authority.Lookup`: split-horizon view, longest-suffix zone, wildcard, in-zone CNAME chase, online ECDSA P-256 RRSIG/NSEC when DO=1) → RRL → reply
  ▼
[5] 256-Shard LRU Cache (`Cache.Get` keyed by lower qname + qtype + qclass + DO + view)
      • Hit → optional async prefetch if hot & near expiry → RRL → reply
  ▼
[6] Resolver (`Resolver.Resolve` via `singleflight.Group`)
      • Forwarding (`fastest` / `parallel` / `failover` / `round_robin` across UDP/TCP/DoT/DoH/DoQ) OR Recursive (root hints + QNAME min + 0x20)
      • On error → RFC 8767 `Cache.GetStale` fallback (30s TTL) or SERVFAIL
      • Post-checks: CNAME cloaking (`Filter.CheckCNAMECloaking`) + DNS rebinding (`Guard.IsDNSRebinding`)
      • Store in `Cache.Set` → RRL (`pass` / `truncate TC=1` / `drop`) → reply
  ▼
Stats Collector (`Stats.Record` → atomic counters, 60s QPS ring, query log ring buffer, top-N maps, Prometheus, WebSocket/SSE broadcast)
```

---

## 3. What Is Implemented vs. Partial / Stubbed / Missing

### Implemented & Tested
- UDP (`SO_REUSEPORT` on Linux), TCP, DoT, DoH (GET/POST), DoQ (RFC 9250) listeners.
- 256-shard LRU cache with TTL adjustment, negative caching, prefetch trigger, serve-stale, domain flush.
- Compact 128-bit `DomainSet` (O(labels), 0 allocs/lookup), hosts/domains/adblock parsing, allowlist priority, regex/wildcard, per-client CIDR policies, Safe Search, CNAME cloaking check.
- Authoritative primary/secondary zones, split-horizon views, wildcards, BIND import/export, AXFR/IXFR + journal, NOTIFY send/receive, ECDSA P-256 online DNSSEC signing (`RRSIG` + `NSEC`).
- Forwarding + iterative recursive resolver, singleflight coalescing, health checks, EDNS0, optional ECS, 0x20, QNAME minimization.
- ACL, per-IP token bucket, RRL with slip, DNS rebinding protection, UDP ANY refusal.
- REST API v1, bcrypt + JWT + API tokens, OpenAPI 3, Prometheus `/metrics`, WebSocket + SSE live stream, HMAC-signed primary→replica clustering, embedded Angular 22 UI.

### Remaining Optional Future Extensions (Beyond Roadmap P1–P12)
1. **Authoritative optional features:** Stub/catalog zones and RFC 2136 Dynamic DNS updates.
2. **Resolver optional features:** Private reverse DNS (`rDNS`) for local client names, DNS64, and RFC 8198 aggressive NSEC caching.

---

## 4. Current SQLite Database Schema (`internal/store/sqlite.go`)

19 tables (SQLite WAL mode, `foreign_keys=ON`):

1. `zones (id, name, type, view, serial, primary_ns, admin_email, refresh, retry, expire, min_ttl, master_addr, allow_transfer_json, notify_targets_json, dnssec_enabled, created_at, updated_at)` — `UNIQUE(name, view)`
2. `records (id, zone_id FK→zones, name, type, ttl, value, priority, weight, port, disabled, comment, created_at, updated_at)` — index `(zone_id, name, type)`
3. `zone_changes (id, zone_id FK→zones, from_serial, to_serial, action, record_name, record_type, record_ttl, record_data, created_at)` — index `(zone_id, from_serial)`
4. `dnssec_keys (id, zone_id FK→zones, key_tag, algorithm, flags, private_pem, public_key, ds_record, active, created_at)` — index `(zone_id)`
5. `blocklists (id, name, url UNIQUE, format, list_type, enabled, rule_count, last_updated, last_error, etag, last_modified, sha256, content, created_at)`
6. `filter_rules (id, action, pattern, match_type, group_id, comment, enabled, created_at)`
7. `client_policies (id, name, identifier UNIQUE, group_id, filtering_enabled, safe_search, parental_categories_json, block_mode, custom_upstreams_json, created_at, updated_at)`
8. `users (id, username UNIQUE, password_hash, role, created_at)`
9. `api_tokens (id, name, token_hash UNIQUE, prefix, role, expires_at, last_used_at, created_at)`
10. `cluster_nodes (id PK, name, role, advertise_url, status, version, zone_count, rule_count, qps, last_seen)`
11. `timeseries_buckets (timestamp PK, total_queries, blocked, cached, forwarded, authoritative, avg_latency_ms)`
12. `settings (key PK, value)`
13. `tsig_keys (id, name UNIQUE, algorithm, secret, created_at)`
14. `filter_groups (id, name UNIQUE, description, enabled, created_at)` — seeded with protected Default group `0`
15. `blocklist_groups (blocklist_id FK→blocklists, group_id FK→filter_groups, PRIMARY KEY) WITHOUT ROWID`
16. `filter_rule_groups (rule_id FK→filter_rules, group_id FK→filter_groups, PRIMARY KEY) WITHOUT ROWID`
17. `client_groups (client_id FK→client_policies, group_id FK→filter_groups, PRIMARY KEY) WITHOUT ROWID`
18. `dns_rewrites (id, domain, answer, comment, enabled, created_at)` — index `(domain)`
19. `timeseries_rollups (granularity, timestamp, total_queries, blocked, cached, forwarded, authoritative, avg_latency_ms, PRIMARY KEY (granularity, timestamp)) WITHOUT ROWID`

Dedicated WAL-mode `querylog.db` (`internal/stats/querylog_store.go`, kept separate from `vortex.db` so cluster replication stays tiny):
1. `ql_domains (id, domain UNIQUE)`
2. `ql_clients (id, client, client_id, UNIQUE(client, client_id))`
3. `ql_upstreams (id, upstream UNIQUE)`
4. `query_log (id, ts_ms, domain_id, client_ref_id, upstream_id, qtype, protocol, status, rcode, latency_us, reason, rule_source, rule_id)` — indexed on `(ts_ms DESC, id DESC)`, `(client_ref_id, ts_ms DESC, id DESC)`, `(domain_id, ts_ms DESC, id DESC)`, `(status, ts_ms DESC, id DESC)`

---

## 5. Current REST API Endpoints (`internal/api/api.go`)

| Group | Method & Path | Auth |
| :--- | :--- | :--- |
| Health & Docs | `GET /healthz`, `GET /readyz`, `GET /metrics`, `GET /api/v1/openapi.json`, `* /dns-query`, `* /dns-query/{clientID}` | Public |
| Auth | `POST /api/v1/auth/login` (public), `GET /api/v1/auth/me` | Auth |
| Realtime | `GET /api/v1/ws`, `GET /api/v1/events` | Auth (Bearer or `?token=`) |
| Stats & Cache | `GET /api/v1/stats/summary`, `GET /api/v1/stats/history`, `GET /api/v1/stats/upstreams`, `GET /api/v1/stats/cache`, `GET /api/v1/querylog`, `POST /api/v1/cache/flush` (Admin) | Auth / Admin |
| Zones & Records | `GET/POST /api/v1/zones`, `POST /api/v1/zones/import`, `GET/PUT/DELETE /api/v1/zones/{id}`, `GET/POST /api/v1/zones/{id}/records`, `PUT/DELETE /api/v1/zones/{id}/records/{recId}`, `GET /api/v1/zones/{id}/export`, `GET /api/v1/zones/{id}/dnssec`, `POST /api/v1/zones/{id}/sync`, `GET/POST /api/v1/tsig-keys`, `DELETE /api/v1/tsig-keys/{id}` | Auth / Admin |
| Filtering & Clients | `GET /api/v1/filter/status`, `GET/POST /api/v1/filter/groups`, `PUT/DELETE /api/v1/filter/groups/{id}`, `GET/POST /api/v1/filter/lists`, `POST /api/v1/filter/lists/refresh`, `PUT/DELETE /api/v1/filter/lists/{id}`, `POST /api/v1/filter/lists/{id}/refresh`, `GET/POST /api/v1/filter/rules`, `PUT/DELETE /api/v1/filter/rules/{id}`, `GET/POST /api/v1/filter/rewrites`, `PUT/DELETE /api/v1/filter/rewrites/{id}`, `GET/POST /api/v1/clients`, `PUT/DELETE /api/v1/clients/{id}` | Auth / Admin |
| Admin & Cluster | `GET/PUT /api/v1/config`, `GET/POST /api/v1/tokens`, `DELETE /api/v1/tokens/{id}`, `GET/POST /api/v1/users`, `DELETE /api/v1/users/{id}`, `GET /api/v1/cluster/nodes`, `POST /api/v1/cluster/sync`, `GET /api/v1/cluster/snapshot` (HMAC), `POST /api/v1/cluster/heartbeat` (HMAC) | Auth / Admin / HMAC |

---

## 6. Current WebSocket & SSE Events (`internal/api/websocket.go`)

- **WebSocket (`GET /api/v1/ws`):** JSON envelope `{"type": "<event>", "data": <payload>}`
  - `type: "summary"` — Sent immediately on connect and every 1 second (`{ summary, cache, upstreams, filter_rules, zones }`).
  - `type: "query"` — Pushed live for each DNS query (`QueryEvent`: `id`, `timestamp`, `domain`, `type`, `client`, `client_id`, `protocol`, `status`, `rcode`, `latency_ms`, `upstream`, `reason`, `rule_source`, `rule_id`).
- **SSE fallback (`GET /api/v1/events`):** `event: summary` (on connect + every 2s) and `event: query` (live `QueryEvent`).
