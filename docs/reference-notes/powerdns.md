# Reference Study 1C: PowerDNS (C++)

Source inspected (read-only): `C:\Users\Abir Siddiky\Desktop\dns-ref\pdns-master`

---

## (a) Exact Files & Directories Read

- **Authoritative (`pdns/` & `modules/`):** `pdns/dnsbackend.hh`, `pdns/ueberbackend.hh`, `pdns/ueberbackend.cc`, `pdns/backends/gsql/gsqlbackend.hh`, `pdns/backends/gsql/ssql.hh`, `modules/gsqlite3backend/gsqlite3backend.cc`, `modules/gpgsqlbackend/gpgsqlbackend.cc`, `modules/gmysqlbackend/gmysqlbackend.cc`, `modules/bindbackend/bindbackend2.hh`, `modules/lmdbbackend/lmdbbackend.hh`, `pdns/distributor.hh`, `pdns/auth-main.cc`, `pdns/auth-packetcache.hh`, `pdns/auth-packetcache.cc`, `pdns/auth-querycache.hh`, `pdns/auth-querycache.cc`, `pdns/auth-zonecache.hh`, `pdns/packethandler.hh`, `pdns/packethandler.cc`, `pdns/communicator.hh`, `pdns/communicator.cc`, `pdns/auth-primarycommunicator.cc` *(replaces `mastercommunicator.cc`)*, `pdns/auth-secondarycommunicator.cc` *(replaces `slavecommunicator.cc`)*, `pdns/tcpreceiver.cc`, `pdns/ws-auth.hh`, `pdns/ws-auth.cc`, `pdns/ws-api.cc`
- **Recursor (`pdns/recursordist/`):** `syncres.hh`, `syncres.cc`, `recursor_cache.hh`, `negcache.hh`, `recpacketcache.hh`, `aggressive_nsec.hh`, `aggressive_nsec.cc`, `rec-nsspeeds.hh`, `rec-main.cc`, `pdns_recursor.cc`, `filterpo.hh`, `rpzloader.cc`, `lua-recursor4.hh`
- **dnsdist (`pdns/dnsdistdist/`):** `dnsdist.hh`, `dnsdist-lbpolicies.hh`, `dnsdist-lbpolicies.cc`, `dnsdist-healthchecks.hh`, `dnsdist-healthchecks.cc`, `dnsdist-backend.hh`, `dnsdist-rule-chains.hh`, `dnsdist-rules.hh`, `dnsdist-rules.cc`, `dnsdist-rules-factory.hh`, `dnsdist-actions.hh`, `dnsdist-dynblocks.hh`, `dnsdist-dynblocks.cc`, `dnsdist-rings.hh`, `pdns/statnode.hh`, `dnsdist-prometheus.hh`, `dnsdist-web.cc`
- **Docs:** `docs/modes-of-operation.rst`, `docs/catalog.rst`, `docs/performance.rst`, `docs/settings.rst`, `docs/http-api/statistics.rst`, `pdns/dnsdistdist/docs/advanced/internal-design.rst`, `pdns/dnsdistdist/docs/guides/downstreams.rst`, `pdns/dnsdistdist/docs/guides/dynblocks.rst`, `pdns/dnsdistdist/docs/advanced/qpslimits.rst`, `pdns/dnsdistdist/docs/advanced/tls-sessions-management.rst`

---

## (b) How Each Feature Works

### 1. Authoritative Server (`pdns/` & `modules/`)
- **Backend Abstraction:** `DNSBackend` defines cursor lookups (`lookup` → `get` → `lookupEnd`), zone transactions, DNSSEC/TSIG/view hooks, and capability flags. `UeberBackend` chains multiple backends per worker thread behind `AuthQueryCache` and `AuthZoneCache` (`g_zoneCache`).
  - **`GSQLBackend` (`gsqlite3`, `gpgsql`, `gmysql`):** Single generic implementation with ~60 prepared `SSqlStatement`s; each DB module supplies only a thin driver (`SSQLite3`/`SPgSQL`/`SMySQL`) and dialect SQL.
  - **`Bind2Backend`:** Loads zone files into immutable `LookButDontTouch<recordstorage_t>` (`shared_ptr<const T>`) swapped atomically on reload.
  - **`LMDBBackend`:** Sharded memory-mapped B+trees encoding keys as `[4B domain_id][reversed labels\0][\0][2B qtype]` so raw B+tree order equals DNS canonical order (`getBeforeAndAfterNames` is a direct cursor step). Separates mutable metadata (`last_check`, `notified_serial`) into `TransientDomainInfoCache` to avoid write amplification.
- **Threads & 3-Tier Caching (`auth-main.cc`, `distributor.hh`, `auth-packetcache.cc`, `auth-querycache.cc`, `auth-zonecache.hh`):**
  - `qthread` receiver threads (`reuseport=yes`) resolve view via `AuthZoneCache` (`NetmaskTree`), check `AuthPacketCache` (1024-shard raw wire-packet cache), and reply directly on hit (patching ID, RD, and 0x20 QNAME case via `spoofQuestion`). Cache misses enter `DNSDistributor` queues.
  - **Overload shedding:** When queue exceeds `overload-queue-length`, receivers serve packet cache only and drop cache misses so the DB recovers; workers drop queued queries older than `queue-limit` ms.
  - `AuthQueryCache` (1024 shards) caches backend RRset lookups (positive + negative) per `(qname, qtype, zoneID)`.
- **Query Algorithm (`packethandler.cc`):**
  - Validates EDNS/cookies/TSIG → dispatches opcode → loops retargeting up to 10 hops (`opcodeQueryInner2`):
    1. `B.getAuth()` → non-auth returns `REFUSED`.
    2. Apex records (`DNSKEY`/`CDNSKEY`/`CDS`/`NSEC3PARAM`/`SOA`, direct `NSEC` trumps CNAME, direct `RRSIG` → `REFUSED`).
    3. `tryReferral()` (explicitly **skipped when `qtype == DS`**).
    4. Single `B.lookup(QType::ANY)` pass collecting matches, CNAME, unauth delegation/glue, `ALIAS`, and `QType::ENT`.
    5. `ALIAS` hands off asynchronously to `DNSProxy` so distributor workers never block.
    6. Empty lookup → `tryWildcard()` (stops immediately if any ancestor record or `QType::ENT` exists, RFC 4592) → `tryDNAME()` (`YXDOMAIN` on >255B) → `makeNXDomain()`.
    7. Non-empty lookup → CNAME retarget, matching auth records (stripping `ENT` so `ENT`-only emits NODATA), or referral.
    8. Post-processing: `doAdditionalProcessing()` → live `addRRSigs()` (NSEC, NSEC3, or NSEC3 narrow) → `AuthPacketCache` insert (skipped if `scopeMask != 0`).
- **Communicator & XFR (`communicator.cc`, `auth-primarycommunicator.cc`, `auth-secondarycommunicator.cc`, `tcpreceiver.cc`):**
  - Priority-deduplicated `UniQueue` (`PdnsControl < Api < Notify < SerialRefresh < SignaturesRefresh`), exponential NOTIFY backoff (`1 + 2^attempts`), linear secondary failure backoff cleared by NOTIFY, SOA RRSIG freshness checks, and Consumer/Producer Catalog Zones (`CATALOG-HASH`).
  - `doAXFRinternal` sends opening SOA *before* spawning parallel `ChunkedSigningPipe` so worker reordering cannot violate RFC 5936. `doIXFR` falls back to AXFR when behind (delta IXFR serving is offloaded to `ixfrdist`).
- **REST API (`ws-auth.cc`, `ws-api.cc`):** `/api/v1/servers/localhost/...` for zones, cryptokeys, TSIG, views, cache flush, redacted config, EWMA stats, and Prometheus `/metrics`.

### 2. Recursor (`pdns/recursordist/`)
- **`SyncRes::doResolve()` (`syncres.cc`):** QNAME minimization (RFC 9156: +1 label for 3 steps then +3 labels, coalescing `_` labels, loop guard `beenthere`, full-QNAME fallback on broken authoritatives) → 2-pass serve-stale wrapper → DS-aware cache ordering (regular cache before CNAME cache when `qtype == DS`) → best delegation NS lookup (`s_savedParentNSSet` fallback if child NS fails) → `doResolveAt()` → 2-pass `sanitizeRecords()` (bailiwick/class/section/wildcard-DNAME checks) → `validateSignatures()` → `checkDenialOfExistence()` → cache update.
- **Caches:** `MemRecursorCache` (1024 shards + companion `NetmaskTree` ECS index + `d_tooBig` poison marker), `NegCache` (128 shards + RFC 8198 root NX trust), `RecursorPacketCache` (1024 shards, wire bytes with TTL aging and refresh-at-TTL-%), and **`AggressiveNSECCache`** (`SuffixMatchTree` synthesizing NXDOMAIN/NODATA/wildcard answers locally from validated NSEC/NSEC3).
- **Speed Tracking & Throttling (`rec-nsspeeds.hh`, `syncres.cc`):**
  - `DecayingEwmaCollection`: lazy exponential decay (`exp(-dt/60)`) on read so previously slow servers drift back toward 0ms and get re-probed; random shuffle + `stable_sort` for tie breaking.
  - Granular throttling: `ServerDown` after `s_serverdownmaxfails` (never for root `.`), plus per-`(IP, qname, qtype)` throttles for timeout, parse error, SERVFAIL/REFUSED, and lame delegations. Never throttles sole forwarder on SERVFAIL or shortened busy timeouts.
- **Thread Model, RPZ & Lua:** Distributor threads (packet cache + `gettag`) → OS pipes → Worker threads running `MTasker` user-space coroutines over `FDMultiplexer` + background Task threads (proactive refresh, async AAAA warming). `DNSFilterEngine` evaluates 5 RPZ trigger maps (QNAME, client IP, NS name, NS IP, response IP) loaded from file or live IXFR (`rpzloader.cc`).

### 3. dnsdist (`pdns/dnsdistdist/`)
- **Load Balancing (`dnsdist-lbpolicies.cc`):** `leastOutstanding`, `firstAvailable`, `wrandom`/`whashed` (stack-allocated array for `<=16` backends), and **`chashed`** (consistent hashing on QNAME with **bounded load** `targetLoad * weight` to preserve backend cache locality without hot-key meltdowns).
- **Active & Lazy Health Checks (`dnsdist-healthchecks.cc`):** Active non-blocking probes with hysteresis (`maxCheckFailures`, `rise`); **Lazy health checks** inspect a per-backend circular buffer of live query outcomes (`Healthy → PotentialFailure → Failed` with exponential probe backoff) to avoid constant probe storms.
- **Dynamic Blocks & Rate Limiting (`dnsdist-dynblocks.cc`, `dnsdist-rings.hh`, `statnode.hh`):** Lock-sharded query/response ring buffers (`try_lock` across shards) scanned in a single periodic pass by `DynBlockRulesGroup` to detect QPS/byte/RCODE/cache-miss floods and **water-torture random-subdomain attacks** via a label-reversed `StatNode` suffix tree, publishing blocks atomically into `NetmaskTree`/`SuffixMatchTree` (with optional eBPF offload).

### 4. Scaling, Anycast & Metrics (`docs/`)
- **Replication:** Native DB replication, Primary/Secondary AXFR/IXFR + TSIG, Autoprimary, and RFC 9432 Catalog Zones.
- **Anycast:** `non-local-bind` (`IP_FREEBIND`), unicast `query-local-address` for outbound traffic, shared `edns-cookie-secret`, shared TLS Session Ticket Encryption Keys (STEKs on `tmpfs`), and shared TCP Fast Open keys across PoPs.
- **Metrics:** Namespaced Prometheus metrics (`pdns_auth_*`, `pdns_recursor_*`, `dnsdist_*`) with explicit types, histograms, and `*_info{version="..."} 1`.

---

## (c) Key Data Structures & Algorithms

- **Non-blocking FIFO Wire Packet Cache (`AuthPacketCache`/`RecursorPacketCache`):** 1024 shards using `try_read_lock`/`try_write_lock` and insert-order FIFO eviction so cache hits never escalate to write locks or stall receiver threads.
- **Lazy Decaying EWMA (`DecayingEwmaCollection`):** `exp(-dt/60)` decay on read + un-decay on update for self-healing authoritative NS selection.
- **`StatNode` Suffix Trie:** Reversed-label domain tree built in a single ring-buffer pass to aggregate subtree NXDOMAIN/query counts for water-torture detection.
- **Consistent Hashing with Bounded Load (`chashed`):** Binary search over precomputed backend hash ring skipping overloaded nodes (`outstanding > targetLoad * weight`).

---

## (d) Subtle Edge Cases & Real-World Bugs Handled

1. **ENT vs. Wildcard vs. NXDOMAIN:** Explicit `QType::ENT` rows block wildcard matching and emit NODATA instead of NXDOMAIN.
2. **Packet Cache 0x20 & EDNS Cookie Hygiene:** Restores original QNAME capitalization on wire hit (`spoofQuestion`); strips EDNS COOKIE from cache hash so different clients share cache; skips caching when `scopeMask != 0`.
3. **DS at Zone Cuts:** Authoritative skips referral on `QTYPE=DS`; recursor checks regular cache *before* CNAME cache on `QTYPE=DS`.
4. **2-Pass Bailiwick Sanitization (`sanitizeRecords`):** Rejects out-of-bailiwick records and wildcard-expanded DNAMEs (RFC 6672 §3.3) before anything enters recursor cache.
5. **Throttling Safety Guards:** Never throttles root `.`, never throttles sole forwarder on SERVFAIL, switches to `cacheOnly` when resolving an NS's own glue to prevent loops, and clamps NS lookup budgets against DNS bombs.
6. **RFC 4035 Additional Section:** Never treats unsigned Additional records as bogus DNSSEC failures.
7. **QNAME Minimization Interop:** Coalesces `_`-prefixed labels (RFC 9156 §2.3) and falls back to full QNAME on broken authoritatives returning NXDOMAIN/REFUSED for ENTs.

---

## (e) Recommendations for Vortex

### Worth Taking for Vortex
1. **Non-Blocking Wire-Bytes Packet Cache (`TryRLock` + FIFO + ID/TTL/0x20 patching):** Biggest single speed win for Vortex — eliminates `dns.Msg.Copy()` allocations on cached hits and prevents GC pointer scanning over cached entries.
2. **Recursive Nameserver Speed Tracking (`DecayingEwma`), Delegation/Glue Cache, & Granular Throttling:** Fixes Vortex's recursive mode (which currently starts from root hints on every query and tries servers blindly) + adds 2-pass bailiwick sanitization and saved parent-NS fallback.
3. **QNAME Minimization Hardening (`_`-label coalescing, 1→3 stepping, loop detection) & RFC 8198 Aggressive NSEC Caching.**
4. **Overload Shedding:** When `inflightSem` approaches saturation, serve packet cache hits and shed misses cleanly instead of degrading everything.
5. **Lazy Health Checks + Consistent Hashing with Bounded Load (`chashed`)** for upstream forwarders and anycast clusters.
6. **Ring-Buffer Water-Torture / Dynamic Block Detection (`StatNode` suffix trie)** as an optional security shield.
7. **Anycast operational options:** `IP_FREEBIND`, shared EDNS cookie secret, and consistent `vortex_*` Prometheus metrics with `vortex_info{version}`.

### Not Worth Taking for Vortex
1. **Stateful Cursor `DNSBackend` & 60 Configurable Raw SQL Strings:** Vortex's clean Go `ZoneStore` + lock-free `atomic.Pointer` snapshots are far faster and safer.
2. **OS-Pipe `Distributor` & `MTasker` User-Space Coroutines:** Go's goroutines + `netpoll` already provide this natively.
3. **Embedded Lua / LuaJIT FFI Scripting Engine:** Adds CGo/sandbox complexity; declarative rules + compiled Go hooks fit a single static binary far better.
4. **NSEC3 Narrow ("White Lies"):** Breaks AXFR/IXFR and RFC 8198 aggressive NSEC caching; stick to standard NSEC/NSEC3 with pre-computed signatures.
5. **Separate `ixfrdist` Binary:** Keep compact SQLite/ring IXFR deltas inside Vortex itself.
