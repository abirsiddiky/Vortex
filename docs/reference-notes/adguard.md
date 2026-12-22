# Reference Study 1A: AdGuard Home (Go)

Source inspected (read-only): `C:\Users\Abir Siddiky\Desktop\dns-ref\AdGuardHome-master`

---

## (a) Exact Files & Directories Read

- Root: `go.mod`, `main.go`
- `internal/dnsforward/`: `dnsforward.go`, `requesthandler.go`, `process.go`, `middleware.go`, `access.go`, `config.go`, `upstreams.go`, `filter.go`, `dnsrewrite.go`, `dns64.go`, `clientid.go`, `msg.go`, `svcbmsg.go`, `stats.go`, `ipset.go`, `dialcontext.go`
- `internal/filtering/`: `filtering.go`, `filter.go`, `dnsrewrite.go`, `rewrites.go`, `hosts.go`, `blocked.go`, `reason.go`, `result.go`, `rulelist/parser.go`, `rulelist/engine.go`, `rulelist/rulelist.go`, `hashprefix/hashprefix.go`, `hashprefix/cache.go`, `safesearch/safesearch.go`, `safesearch/rules.go`, `safesearch/rules/google.txt`
- `internal/querylog/`: `qlog.go`, `querylogfile.go`, `qlogfile.go`, `qlogreader.go`, `search.go`, `searchcriterion.go`, `entry.go`, `decode.go`
- `internal/stats/`: `stats.go`, `unit.go`
- `internal/client/`: `storage.go`, `index.go`, `runtimeindex.go`, `persistent.go`, `client.go`, `addrproc.go`, `upstreammanager.go`
- `internal/home/`: `home.go`, `config.go`, `web.go`, `control.go`, `auth.go`, `authhttp.go`, `authratelimiter.go`, `tls.go`, `doh.go`, `signal.go`, `service.go`
- `internal/aghtls/`: `defaultmanager.go`
- `internal/updater/`: `updater.go`
- `internal/ossvc/`: `reloadmanager.go`
- `internal/dhcpsvc/`: `dhcpsvc.go`

---

## (b) How Each Feature Works

### 1. Request Processing Pipeline (`internal/dnsforward`)
AdGuard Home wraps `github.com/AdguardTeam/dnsproxy` (`proxy.Proxy`) with three outer middlewares (`Server.newProxyConfig` in `config.go`) followed by an ordered 9-stage pipeline (`Server.ServeDNS` in `requesthandler.go`):

**Outer Middlewares:**
1. **Rate limit** (`ratelimit.NewMiddleware`): Per-subnet (default `/24` IPv4, `/56` IPv6) rate limiter with CIDR allowlist bypass.
2. **Logging** (`logMiddleware.Wrap` in `middleware.go`): Pools `[]slog.Attr` (`syncutil.Pool`) per request to avoid logger allocations.
3. **Access & ClientID** (`Server.Wrap` in `middleware.go`):
   - Extracts `clientID` from DoH route `/dns-query/{ClientID}`, DoH `Host`/SNI subdomain, or DoT/DoQ TLS SNI subdomain (`clientIDFromDNSContext`).
   - Checks `Server.IsBlockedClient` against lock-free `atomic.Pointer[accessManager]` (`access.go`), supporting allowlist mode (when `AllowedClients` is non-empty) vs. blocklist mode, plus `blockedHostsEng` (`version.bind`, `id.server`, `hostname.bind`).
   - **Amplification protection (`serveBlockedResponse`):** Silently drops (`proxy.ErrDrop`) blocked UDP/DNSCrypt queries while returning `REFUSED` on TCP/DoT/DoH/DoQ.

**9-Stage Pipeline (`process.go`):**
1. `processInitial` — Async client enrichment (`addrProc.Process`); short-circuits `AAAA` when `AAAADisabled`, Firefox DoH canary `use-application-dns.net.` → `NXDOMAIN`, and `healthcheck.adguardhome.test.` → `NOERROR`; resolves temporary protection pause & per-client `filtering.Settings`.
2. `processDDRQuery` — Answers `_dns.resolver.arpa.` (`SVCB`) advertising DoH (`alpn=h2`, `dohpath`), DoT (only if TLS cert has IP SANs), and DoQ (`alpn=doq`).
3. `processDHCPHosts` — Answers `<host>.<localDomainSuffix>` from DHCP leases (with DNS64 synthesis when enabled).
4. `processDHCPAddrs` — Answers private `PTR` lookups from DHCP leases.
5. `processFilteringBeforeRequest` — Calls `dnsFilter.CheckHost`. Rewrites CNAME-only results onto `req.Question[0].Name` (saving `origQuestion`) so stage 6 resolves the target; synthesizes blocked or `$dnsrewrite` answers (`A`, `AAAA`, `PTR`, `TXT`, `MX`, `SRV`, `SVCB`, `HTTPS`).
6. `processUpstream` — Attaches lazy per-client `CustomUpstreamConfig` and delegates to `proxy.Resolve` (handles cache, `load_balance` / `parallel` / `fastest_addr`, fallback upstreams, ECS, DNS64, BogusNXDomain, and private PTR routing).
7. `processFilteringAfterResponse` — Restores original question + prepends synthetic CNAME if rewritten; otherwise checks upstream `CNAME` targets, `A`/`AAAA` IPs, and **`HTTPS` `SVCBIPv4Hint`/`SVCBIPv6Hint` IPs** (`filterHTTPSRecords`) against filters, stripping `ipv6hint` if `AAAADisabled`.
8. `ipset.process` — Populates Linux netfilter ipsets for matched domains.
9. `processQueryLogsAndStats` — Anonymizes client IP, records query log & hourly stats (keyed by `clientID` or IP), sets `Compress = true`.

**Bootstrap, Fallback, Internal Proxy & Private rDNS (`upstreams.go`, `dnsforward.go`):**
- **Bootstrap:** `ConsequentResolver` tries `/etc/hosts` first, then `ParallelResolver` wrapping `CachingResolver` instances for configured bootstrap DNS IPs.
- **Internal Proxy (`prepareInternalProxy`):** Dedicated unstarted 4 KiB-cache `proxy.Proxy` used for AdGuard's own outbound DNS (rDNS, updates) so internal traffic never pollutes stats or triggers filters.
- **Private rDNS (`filterOutAddrs`):** Expands own wildcard listen addresses (`0.0.0.0`/`::`) to all host interface IPs and strips them from OS `/etc/resolv.conf` resolvers to prevent forwarding loops.

### 2. Filtering Engine (`internal/filtering`)
`DNSFilter.CheckHost` evaluates checkers in strict order:
1. **Legacy DNS Rewrites (`rewrites.go`):** Exact & wildcard `*.domain` overrides (`CNAME` > `A`/`AAAA`, exact > longest wildcard) with visited-set CNAME loop detection.
2. **System `/etc/hosts` (`hosts.go`):** Forward `A`/`AAAA` and reverse `PTR`.
3. **Dual `urlfilter.DNSEngine` (`filtering.go`):** `filteringEngineAllow` (`WhitelistFilters`) is queried **first**; then `filteringEngine` (`UserRules` + enabled `Filters`). Supports hosts, domains, and Adblock syntax including `$important`, `$badfilter`, `$dnsrewrite`, `$client`, `$dnstype`, and `@@` exceptions. `$dnsrewrite` runs even when protection is temporarily paused.
4. **Blocked Services (`blocked.go`):** Pre-parsed service rule lists gated by a weekly pause schedule (`schedule.Weekly`).
5. **Safe Browsing & Parental Control (`hashprefix/`):** Privacy-preserving 2-byte SHA-256 prefix DNS TXT lookups over ≤4 subdomain labels above the ICANN public suffix, with LRU positive + negative prefix caching.
6. **Safe Search (`safesearch/`):** Embedded `$dnsrewrite=NOERROR;CNAME;...` rule files per search engine compiled into a cached `urlfilter.DNSEngine`.

**Filter Updates & Hot Swap (`filter.go`, `rulelist/parser.go`):**
- Streams remote downloads (capped at 256 MiB) through `rulelist.Parser` into an atomic pending file (`aghrenameio`), computing an incremental IEEE **CRC-32** over rule lines only while rejecting HTML error pages (`<html`/`<!doctype`) and binary garbage (`likelyBinary`).
- Skips reload if CRC-32 is unchanged. Rebuilds engines on a background coalescing channel (`filtersInitializerChan`), swaps under `engineLock.Lock()`, closes old storage, and calls `debug.FreeOSMemory()`.

### 3. Query Log & Stats (`internal/querylog`, `internal/stats`)
- **Query Log:** In-memory `RingBuffer[*logEntry]` (default 1000) flushes asynchronously in batches to append-only compact JSONL (`querylog.json` with short keys `T`, `QH`, `QT`, `IP`, `CID` and base64 wire-packed DNS answers). Rotates hourly (`querylog.json` → `querylog.json.1`) by peeking only the first 512 bytes for the oldest timestamp.
- **Fast Search & Pagination:** `qLogFile` reads backwards with a 1.6 MiB sliding buffer; `seekTS` performs **byte-offset binary search** for `older_than` cursors; `searchCriterion.quickMatch` inspects raw JSON substrings (`"QH"`, `"IP"`, `"CID"`, `"Reason"`) before running streaming JSON decode (`decode.go`).
- **Stats:** In-memory current-hour `unit` (plain counters + maps). Every 1s `periodicFlush` checks hour rollover; on rollover it **truncates top-N maps to top 100**, persists one `gob`-encoded blob into `bbolt` (`stats.db`) keyed by big-endian hour ID, and evicts the single expired hour bucket. Queries over >7 days roll hourly units into UTC-aligned daily buckets (`countHours`).

### 4. Clients, Auth, TLS, Config & Single-Binary Operations (`internal/client`, `internal/home`, `internal/aghtls`, `internal/updater`)
- **Clients:** Separate persistent index (`ClientID` → exact `IP` → longest-prefix sorted `CIDR` → DHCP `MACByIP` → `MAC`) and runtime index (`etc/hosts` > `DHCP` > `rDNS` > `ARP` > `WHOIS`) enriched asynchronously via bounded channel + 10k LRU cache. Per-client custom upstreams compile lazily (`upstreamManager`) with timestamp invalidation.
- **Auth & TLS:** `bcrypt` + `HttpOnly` session cookies + login brute-force rate limiter keyed by remote TCP IP. `aghtls.DefaultManager` watches cert/key files via `fsnotify` and serves live certificates via `tls.Config.GetCertificate`.
- **Single Binary & Ops:** Embeds UI (`//go:embed`) and timezone DB (`_ "time/tzdata"`), DoH mounted before auth middleware, atomic YAML config writes (`renameio`) with schema version migrations, and pre-flight `--check-config` validation in `updater`.

---

## (c) Data Structures & Algorithms

- **Lock-free ACL:** `atomic.Pointer[accessManager]` containing hash sets (`netip.Addr`, `string`), `[]netip.Prefix`, and a mini `urlfilter.DNSEngine` for blocked hostnames.
- **5-Index Persistent Client Store:** O(1) maps for Name, ClientID, IP, fixed-byte MAC (`[6]/[8]/[20]byte`), plus a `SortedMap[netip.Prefix, UID]` sorted by descending prefix length for longest-prefix CIDR matching.
- **Streaming CRC-32 Filter Parser:** Single-pass line filter + checksum + HTML/binary sniff + atomic rename.
- **Reverse-Scan JSONL + Byte-Offset Binary Search:** Cursor seeks in O(log fileSize) without loading files or incurring SQLite write amplification per query, paired with pre-decode string matching.
- **Bounded-Cardinality Hourly Stats Units:** Top-100 map truncation at hour rollover prevents random-subdomain floods from bloating disk storage.

---

## (d) Subtle Edge Cases & Real-World Bugs Handled

1. **Private rDNS loops:** Expands `0.0.0.0`/`::` listen addresses to all interface IPs and removes self from system resolvers before forwarding private PTRs.
2. **HTTPS/SVCB IP hint bypass:** Filters `SVCBIPv4Hint` / `SVCBIPv6Hint` in `HTTPS` records and strips `ipv6hint` when IPv6 is disabled.
3. **EDNS0 on `NOTIMPLEMENTED`:** Attaches OPT (1452-byte UDP payload) so upstream/stub resolvers don't cache EDNS failure.
4. **Zero-TTL local PTRs:** Treats `TTL >= 0` (not `> 0`) as valid for router PTR replies.
5. **UDP amplification on blocked clients:** Drops UDP silently (`ErrDrop`) instead of replying `REFUSED`.
6. **DDR DoT IP SAN check:** Only advertises DoT in `_dns.resolver.arpa.` when the cert contains IP SANs.
7. **IPv6 zone stripping:** Calls `ip.WithZone("")` before `netip.Prefix.Contains` checks.
8. **Windows file locks during filter reload:** Reads filter lists into memory on Windows instead of holding open file descriptors.
9. **Captive portal / HTML 200-OK blocklist protection:** Rejects HTML and binary payloads before swapping active filter files.
10. **Anti-patterns to avoid from AdGuard Home:** Write-locking `confMu.Lock()` on every `Stats.Update`, writable `bbolt` tx on read-only stats API, `bbolt` mmap failures on NAS/FUSE, and full stop-sleep-restart (`time.Sleep(100ms)`) on `Reconfigure`.

---

## (e) Recommendations for Vortex

### Worth Adopting
1. **Wire per-client custom upstreams lazily** (with global config generation invalidation) — Vortex already stores `custom_upstreams_json` in SQLite.
2. **Per-domain conditional upstreams + fallback upstreams + caching parallel bootstrap DNS** (`/etc/hosts` first).
3. **Key Adblock modifiers (`$important`, `$badfilter`, `$dnsrewrite`, `$client`, `$dnstype`) & filter provenance** (which list/rule matched) without sacrificing O(labels) 0-alloc lookups for bulk blocklists.
4. **Filter download validation** (HTML/binary rejection, CRC-32/ETag no-op skip, atomic rollback).
5. **DNS rewrites (exact + wildcard + CNAME loop guard) & `HTTPS` `ipv4hint`/`ipv6hint` post-response filtering.**
6. **Async buffered persistent Query Log** (off the DNS hot path) + **hourly/daily stats rollups with top-100 truncation** in SQLite.
7. **Protocol & ops hardening:** Private rDNS self-loop stripping, UDP silent drop on ACL deny, `fsnotify` TLS cert hot-reload, DoH `/dns-query/{ClientID}` & DoT/DoQ SNI ClientID, `_ "time/tzdata"`, login brute-force rate limiter.

### Not Worth Adopting
1. **`bbolt` secondary DB:** Vortex already uses pure-Go SQLite WAL cleanly; a second embedded DB adds complexity and NAS/FUSE mmap issues.
2. **Built-in DHCP server (`dhcpd`/`dhcpsvc`):** Huge OS-specific raw-socket burden (unsupported on Windows); prefer RFC 2136 DDNS or external lease ingestion.
3. **Self-updater & `kardianos/service` wrapper:** Conflicts with Docker/systemd/package workflows; keep clean static binary + `vortex.service` + `Dockerfile`.
4. **AdGuard-hosted Safe Browsing/Parental endpoints:** Vendor-locked; keep Vortex's filtering provider-agnostic.
5. **DNSCrypt & Linux `ipset`:** Legacy/router-specific; DoH/DoT/DoQ already cover encrypted transport cleanly.
