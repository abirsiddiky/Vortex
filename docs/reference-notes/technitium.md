# Reference Study 1B: Technitium DNS Server (C#)

Source inspected (read-only): `C:\Users\Abir Siddiky\Desktop\dns-ref\DnsServer-master`

---

## (a) Exact Files & Directories Read

- Docs: `SupportedRFCs.md`
- `DnsServerCore/Dns/Trees/`: `DomainTree.cs`, `ZoneTree.cs`, `AuthZoneTree.cs`, `AuthZoneNode.cs`, `CacheZoneTree.cs`
- `DnsServerCore/Dns/Zones/`: `Zone.cs`, `AuthZone.cs`, `AuthZoneInfo.cs`, `ApexZone.cs`, `SubDomainZone.cs`, `PrimarySubDomainZone.cs`, `PrimaryZone.cs`, `SecondaryZone.cs`, `StubZone.cs`, `ForwarderZone.cs`, `CatalogZone.cs`, `SecondaryCatalogZone.cs` (outline), `CacheZone.cs`
- `DnsServerCore/Dns/ZoneManagers/`: `AuthZoneManager.cs`, `CacheZoneManager.cs`, `BlockListZoneManager.cs`, `AllowedZoneManager.cs`, `BlockedZoneManager.cs`, `SpecialZoneManager.cs`
- `DnsServerCore/Dns/Dnssec/`: `DnssecPrivateKey.cs`
- `DnsServerCore/Dns/`: `DnsServer.cs`, `ResolverDnsCache.cs`, `ResolverPrefetchDnsCache.cs`, `StatsManager.cs`
- `DnsServerCore/`: `LogManager.cs`, `Dhcp/DhcpServer.cs`
- `DnsServerCore.ApplicationCommon/`: `IDnsApplication.cs`, `IDnsApplicationPreference.cs`, `IDnsAppRecordRequestHandler.cs`, `IDnsAuthoritativeRequestHandler.cs`, `IDnsPostProcessor.cs`, `IDnsQueryLogger.cs`, `IDnsQueryLogs.cs`, `IDnsRequestBlockingHandler.cs`, `IDnsRequestController.cs`, `IDnsServer.cs`
- `DnsServerCore/Dns/Applications/`: `DnsApplicationManager.cs`, `DnsApplication.cs`, `DnsApplicationAssemblyLoadContext.cs`
- `Apps/`: `AdvancedForwardingApp/App.cs`, `SplitHorizonApp/SimpleAddress.cs`, `SplitHorizonApp/AddressTranslation.cs`

---

## (b) How Each Feature Works

### 1. Authoritative Engine (`AuthZoneManager`, `AuthZoneTree`, `Zones/*`)
- **Zone Hierarchy:** `Zone` → `AuthZone` → `ApexZone` (SOA, ACLs, NOTIFY, IXFR history, expiry) vs. `SubDomainZone` (child owner pointing back to `_authoritativeZone`). Concrete apexes: `PrimaryZone`, `SecondaryZone`, `StubZone`, `ForwarderZone`, `SecondaryForwarderZone`, `CatalogZone`, `SecondaryCatalogZone`.
- **Dual-Pointer Zone Cuts (`AuthZoneNode`):** Each node holds two independent atomic references (`_apexZone` and `_parentSideZone`) updated via `Interlocked.CompareExchange`. This cleanly represents both parent-side delegation (`NS` + `DS`) and child-side apex (`SOA` + `DNSKEY`) at the exact same owner name when one server hosts both zones.
- **Single-Pass Lookup (`ZoneTree.FindZoneNode` → `AuthZoneManager.InternalQuery`):**
  - One lock-free (`Volatile.Read`) descent tracks exact/wildcard match, `closestSubDomain` (preserving highest `DNAME`), `closestDelegation` (deepest active `NS`), and `closestAuthority` (deepest `ApexZone`).
  - **RFC 4592 Wildcards & ENTs:** Peeks at child byte `1` (`*`) during descent unless the query label is a literal `*`; clears candidate wildcard whenever a closer real subdomain exists or target is an Empty Non-Terminal (`AuthZoneTree.SubDomainExists`).
  - **DS at Apex:** Redirects `QTYPE=DS` on an `ApexZone` to `_parentSideZone` (or walks `GetParentZone` for parent SOA/NSEC NODATA).
  - **DNAME, CNAME & ANAME:** `DoDNAMESubstitution` synthesizes CNAME (returning `YXDomain` if name length overflows RFC 1035 limits); `ResolveCNAME` chases up to 16 local hops with cycle detection; `ProcessANAMEAsync` resolves apex `ANAME`/`ALIAS` targets (taking `min(anameTTL, targetTTL)` and honoring ECS).
  - **Additional Section:** Attaches glue for `NS`, `A`/`AAAA` for `MX`/`SRV`, and follows `SVCB`/`HTTPS` AliasMode/ServiceMode targets with loop detection. Multi-record `A`/`AAAA`/`NS` RRsets are shuffled for round-robin balance.

### 2. Zone Transfers, NOTIFY, Timers & Catalog Zones
- **AXFR/IXFR (`DnsServer.ProcessZoneTransferQueryAsync`):** Over TCP/TLS/QUIC (UDP AXFR → `FORMERR`; UDP IXFR truncates to SOA if oversized). Enforces network ACL + optional **TSIG** key allowlist (`VerifySignedRequest` → `SignResponse`, 300s fudge).
- **IXFR History & Condensation:** `ApexZone.CommitAndIncrementSerial` stores `[oldSOA, deletedRRs, newSOA, addedRRs]` and prunes older than `soa.Refresh + soa.Retry + 300s`. `CondenseIncrementalZoneTransferRecords` collapses multi-serial diffs into one clean delete/add delta (falling back to AXFR if client serial is absent).
- **SOA Serials & Secondary Sync:** Supports monotonic or `YYYYMMDDnn` date serials (`UseSoaSerialDateScheme`) with RFC 1982 wrap comparison. `SecondaryZone.RefreshZoneAsync` supports TCP, **XoT (RFC 9103)**, and **XoQ**, honors **RFC 7314 EDNS EXPIRE**, validates **RFC 8976 ZONEMD** digests, enforces `MinSoaRefresh`/`MinSoaRetry`, and marks expired zones inactive (`IsActive = false`).
- **NOTIFY:** Deduplicates in-flight targets (`_notifyList`), retries only failed secondaries (`_notifyFailed`), and clears failure state as soon as a secondary completes an XFR.
- **Catalog Zones (`CatalogZone`, `SecondaryCatalogZone`):** Implements RFC 9432 plus `.ext.` properties to auto-provision member zones across secondaries.

### 3. DNSSEC (Pre-Computed Incremental Signing, Rollover, NSEC/NSEC3)
- **Pre-Computed + Incremental Online Maintenance:** `SignZone` signs all RRsets and builds NSEC/NSEC3 chains once; subsequent mutations call `PrimaryZone.UpdateDnssecRecordsFor(zone, type)` under `_dnssecUpdateLock` to re-sign only the touched RRset, relink adjacent NSEC/NSEC3 nodes, and re-sign SOA. Query serving simply appends pre-signed `RRSIG`s (**zero query-time crypto latency**).
- **Automatic Signature Refresh:** Validity = `2 * SOA.Expire`; background timer re-signs any RRSIG entering its final `1/3` lifetime.
- **RFC 7583 + RFC 5011 Key Rollover (`DnssecPrivateKeyState`):** `Generated → Published → Ready → Active → Retired → Revoked (KSK) → Dead → Removed`. Automatically polls parent zone for DS publication before activating a new KSK and sets RFC 5011 Revoke bit on retirement.
- **NSEC3:** SHA-1 without Opt-Out; hashes every ENT explicitly; stores hashed NSEC3 nodes inside `AuthZoneTree` for O(label) closest-encloser + next-closer + wildcard cover proofs.

### 4. Recursive Resolver & Cache (`CacheZoneManager`, `CacheZone`, `ResolverPrefetchDnsCache`)
- **Cache Tree:** `CacheZoneTree` maps domain → `CacheZone` (`ConcurrentDictionary<RRType, ...>` + optional `_ecsEntries` per `NetworkAddress` for RFC 7871 ECS and Advanced Forwarding isolation). Separates parent delegation `NS` from authoritative `CHILD_NS`.
- **Negative & Failure Caching:** RFC 2308 negative cache (default 300s), RFC 9520 failure cache (default 10s), and DNSSEC `BadCache`. Refuses to overwrite a valid (or valid stale) entry with a failure cache entry.
- **Serve-Stale (RFC 8767):** Keeps expired records up to 3 days; serves with 30s TTL + EDE `StaleAnswer` if in-flight resolution exceeds `min(1800ms, clientTimeout - 200ms)` or fails (`resetExpiry = +30s` to avoid hammering dead upstreams).
- **On-Hit Trigger Prefetching:** Replaced old stats-sampled auto-prefetch with pure on-hit triggers (`origTTL >= 2s` and `remTTL <= 9s` or stale), using `ResolverPrefetchDnsCache` to bypass only the target question while still leveraging cached NS/glue delegations.
- **Singleflight + Bounded Pool:** `ConcurrentDictionary<string, Task<RecursiveResolveResponse>> _resolverTasks` coalesces identical in-flight queries on a bounded `TaskPool` (`100 * cores` concurrency, `maxConcurrent * 50` queue).
- **Eviction:** 60s maintenance timer runs expired sweep + **halving-cutoff LRU sweep** (`86400s → 43200s → ... → 1s` on `LastUsedOn`) when over `_maximumEntries`, avoiding global LRU locks.

### 5. Block Lists, DNS Apps, Stats, Conditional Forwarders & RFC 2136
- **Blocklists (`BlockListZoneManager`):** Immutable-swapped flat `Dictionary<string, ...>` walked label-by-label (`GetParentZone`), checked before upstream AND on every CNAME target (CNAME cloaking). Supports `If-Modified-Since` caching and EDE `Blocked` attribution.
- **DNS Apps Interfaces:** Clean ordered extension points: `IDnsRequestController` (earliest allow/drop/refuse), `IDnsAuthoritativeRequestHandler`, `IDnsAppRecordRequestHandler` (per-record JSON like Split-Horizon), `IDnsRequestBlockingHandler`, `IDnsPostProcessor`, and `IDnsQueryLogger`/`IDnsQueryLogs`.
- **Stats (`StatsManager`):** Single-reader `Channel<T>` decouples hot DNS path from 60-minute ring buffer → hourly `.stat` (top-1000 truncated after 1h) → daily `.dstat` (12-month cache) → on-the-fly monthly views. Tracks query types, transport protocols (`UDP/TCP/DoT/DoH/DoQ`), response types, and per-IP UDP/TCP counts (reused as 10s-sampled QPM rate-limit snapshots with UDP `TC=1` slip).
- **Conditional Forwarders:** Priority-tiered racing (concurrent within tier, cancel losers on first answer, fall back to next tier via `ResolverPrefetchDnsCache`).
- **RFC 2136 DDNS (`ProcessUpdateQueryAsync`):** Full prerequisite checks, per-TSIG-key granular `UpdateSecurityPolicies` (key → domain/wildcard → allowed RR types), transactional in-memory rollback on error, and automatic secondary→primary forwarding.

---

## (c) Data Structures & Algorithms

- **41-Symbol Compressed Reversed-Label `ByteTree` (`DomainTree<T>`):** Encodes `.`, `*`, `-`, `/`, `0-9`, `_`, `a-z` TLD-first with `Volatile.Read` child arrays for lock-free single-pass authoritative and cache traversal.
- **Dual-Pointer `AuthZoneNode`:** Lock-free `Interlocked.CompareExchange` separation of parent delegation and child apex.
- **Halving-Cutoff LRU Cache Eviction:** O(N) background pass using atomic `LastUsedOn` timestamps with halving recency thresholds — eliminates per-hit LRU mutex writes.
- **Channel-Decoupled Single-Consumer Stats Aggregator:** Zero contention on DNS workers; hierarchical minute → hour → day rollups with bounded top-N truncation.

---

## (d) Subtle Edge Cases & Real-World Bugs Handled

1. **Literal `*.example.com` queries** do NOT trigger wildcard expansion (RFC 4592 §2.3); ENTs block wildcards and skip wildcard NSEC disproof.
2. **NSEC3-only nodes (`HasOnlyNSec3Records`)** are never treated as existing owner names (RFC 5155 §7.2.8).
3. **Stale CNAME hijack:** Caching a fresh non-CNAME RR deletes any expired stale CNAME at that owner so serve-stale cannot shadow fresh answers.
4. **DS queries on allowlisted domains:** Rewrites `QTYPE=DS` → `A` during allowlist check so DS queries don't bypass DNSSEC validation.
5. **Synthesized DNAME CNAMEs** are never cached directly; regenerated dynamically on cache hit.
6. **UDP truncation interop:** Strips additional/glue records before setting `TC=1` on `MX`/`SRV`/`SVCB`/`HTTPS` (some MTAs fail TCP fallback); obeys RFC 8945 §5.3 for truncated TSIG responses; forces `TC=1` on UDP `ANY`.
7. **Locally served zones (`SpecialZoneManager`, RFC 6303/6761):** Answers private/special zones locally while returning null for `DS` on `.test`/`.invalid`/`.local`/`.onion` so DNSSEC validators can prove non-existence from root.
8. **Packet reflection & bogus QTYPE guards:** Silently drops `QR=1` response packets; returns `FORMERR` on `OPT`/`TSIG` queries and `REFUSED` on `RRSIG` queries with RFC 8914 EDE codes.
9. **IXFR Microsoft DNS interop:** Deduplicates duplicate delete records during IXFR diff condensation.
10. **NOTIFY concurrency race:** Clears `_notifyTimerTriggered` *before* awaiting network I/O so concurrent edits during slow secondary timeouts are never dropped.

---

## (e) Recommendations for Vortex

### Worth Taking for Vortex
1. **Pre-computed + incremental DNSSEC signing:** Move Vortex's authoritative ECDSA P-256 signing out of the query hot path (`authority/dnssec.go`) into zone compilation/mutation time, caching `RRSIG`s and `NSEC` chains on `zoneRuntime` with automatic refresh before expiration.
2. **Dual-pointer zone cut & single-pass authoritative lookup (RFC 4592 + ENT + delegations + glue):** Fix Vortex's wildcard/ENT edge cases and support parent+child zones, `NS` referrals with glue, `DS` at apex redirect, and `DNAME`/`ANAME`.
3. **TSIG authentication for AXFR/IXFR/NOTIFY + IXFR diff condensation + secondary expiry (`IsActive`):** Harden Vortex's zone transfers beyond CIDR-only ACLs.
4. **Halving-cutoff periodic cache eviction & RFC 8767/9520 refinements:** Protect valid/stale entries from `FailureCache` overwrites, clear stale CNAMEs on positive cache writes, add `ResolverPrefetchCache` delegation reuse, and emit RFC 8914 Extended DNS Errors (EDE).
5. **Channel-decoupled stats aggregator + query type & protocol breakdown:** Eliminate synchronous `logMu.Lock()`/`topMu.Lock()` in Vortex's `Stats.Record` hot path via a buffered channel + single consumer goroutine; add `qtype` and `protocol` distributions to `Summary`.
6. **Protocol edge-case hardening:** Drop `QR=1` packets, strip glue before UDP `TC=1` on MX/SRV/SVCB/HTTPS, add RFC 6303/6761 locally served zones, and add priority-tiered concurrent conditional forwarders.
7. **Compiled-in Go hook interfaces (`RequestController`, `PostProcessor`, `QueryLogger`):** Borrow Technitium's clean pipeline extension interfaces as idiomatic Go interfaces without dynamic DLL loading.

### Not Worth Taking for Vortex
1. **Dynamic runtime plugin/DLL loader (`AssemblyLoadContext`):** Go's `plugin` package is Linux-only, fragile, and cannot unload memory.
2. **Hand-rolled binary serialization codecs (`v1–v14`):** Vortex already has schema-migrated SQLite (`internal/store/sqlite.go`).
3. **Built-in DHCP server:** Heavy OS-specific surface area; prefer optional RFC 2136 DDNS or REST API lease sync.
4. **Stats-sampled auto-prefetch:** Deprecated by Technitium itself; on-hit trigger prefetching is simpler and already fits Vortex's `cache.Get`.
5. **RFC 9432 vendor `.ext.` Catalog Zones early on:** Vortex already has native HMAC-signed primary→replica cluster replication (`internal/cluster`).
