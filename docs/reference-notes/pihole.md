# Reference Study 1D: Pi-hole Core (`pi-hole-master`)

Source inspected (read-only): `C:\Users\Abir Siddiky\Desktop\dns-ref\pi-hole-master` (Pi-hole v6 core; the C DNS engine `FTL` lives in a separate repository).

---

## (a) Exact Files & Directories Read

- Root: `gravity.sh`, `pihole`, `README.md`, `AGENTS.md`, `manpages/pihole.8`
- `advanced/Templates/`: `gravity.db.sql`, `gravity_copy.sql`, `gravity_resync.sql`, `pihole.cron`, `pihole-FTL.systemd`, `pihole-FTL-prestart.sh`, `pihole-FTL-poststop.sh`, `logrotate`
- `advanced/Scripts/`: `api.sh`, `list.sh`, `query.sh`, `piholeLogFlush.sh`, `piholeNetworkFlush.sh`, `piholeDebug.sh`, `utils.sh`, `version.sh`, `updatecheck.sh`, `database_migration/gravity-db.sh`, `database_migration/gravity/{3_to_4,4_to_5,6_to_7,8_to_9,9_to_10,13_to_14,14_to_15,15_to_16,16_to_17,17_to_18,18_to_19,19_to_20,20_to_21}.sql`
- `advanced/bash-completion/`: `pihole.bash`, `pihole-ftl.bash`
- `automated install/basic-install.sh` (cron & install sections)
- `test/`: `test_gravity.bats`, `test_list.bats`, `test_logflush.bats`, `test_network.bats`

---

## (b) How Each Feature Works

### 1. Gravity Adlist Pipeline (`gravity.sh` + `advanced/Templates/gravity*.sql`)
Pi-hole v6 builds `gravity.db` into a sibling temp DB (`${GRAVITYDB}_temp`) and swaps it atomically via `mv` (`rename(2)`). *(Note: there is no `gravity_copy_table_row` function in v6; it uses `ATTACH DATABASE` scripts `gravity_copy.sql` and `gravity_resync.sql`, and delegates parsing/insertion to `pihole-FTL`.)*

1. **Privilege drop & lock:** Drops root via `setpriv --reuid=pihole --regid=pihole --init-groups` and acquires non-blocking `flock -n` on `gravity.lock`.
2. **Readiness & optional recovery (`database_recovery`):** Checks DNS resolution via `getent hosts`; `-r recover` runs `PRAGMA integrity_check` + `pragma_foreign_key_check` (excluding `gravity`/`antigravity`) and stages `.recover` to a temp SQL file before replaying.
3. **Temp DB & user-table copy (`gravity_copy.sql`):** Creates `${GRAVITYDB}_temp` from `gravity.db.sql`, temporarily drops `tr_*_add` triggers, copies `"group"`, `domainlist*`, `adlist*`, `client*` from live DB. If live DB fails, `try_restore_backup()` walks `gravity_backups/gravity.db.{1..10}` to recover automatically.
4. **Download, conditional HTTP caching & self-block bypass (`gravity_DownloadBlocklistFromUrl`):**
   - Queries `vw_adlist` (`enabled = 1`), separating `type = 0` (`gravity` blocklist) from `type = 1` (`antigravity` allowlist subscription).
   - **Self-blocked adlist host bypass:** If a list's host is currently blocked by Pi-hole itself, resolves it directly against `dns.upstreams[0]` via `dig` and passes `--resolve host:port:ip` to `curl`.
   - **Dual conditional HTTP caching:** Uses `--compressed`, `--etag-save`/`--etag-compare`, **and** `-z` (`If-Modified-Since`) fallback.
   - **Statuses:** `1` = updated (SHA-1 changed), `2` = unchanged / HTTP `304`, `3` = failed & fell back to cached `listsCache/list.<id>.<domain>.domains`, `4` = failed with no cache.
   - Delegates parsing (`pihole-FTL <gravity|antigravity> parseList ...`) and builds non-unique `idx_gravity`/`idx_antigravity` **after** bulk load, followed by `PRAGMA analysis_limit=1000; ANALYZE`.
5. **Concurrent-edit resync & atomic swap (`gravity_resync.sql`, `gravity_swap_databases`):**
   - Right before swap, snapshots freshly computed `adlist` stats into `TEMP TABLE adlist_run`, reloads live `"group"`/`domainlist*`/`adlist*`/`client*` so web/API edits made during the download are never lost, and restores fresh stats where `(id, address, type)` still match.
   - Compacts retiring live DB (`DROP TABLE gravity; DROP TABLE antigravity; VACUUM`) into rotating `gravity_backups/gravity.db.{1..10}` (so backups stay tiny), then atomically replaces `gravity.db`.

### 2. Per-Client Many-to-Many Group Policies (`gravity.db.sql` v21)
- Protected Default Group `id = 0` (`tr_group_zero` resurrects it on delete).
- `WITHOUT ROWID` junction tables (`adlist_by_group`, `domainlist_by_group`, `client_by_group`) with reverse covering indexes (`idx_*_by_group_gid (group_id, ...)`).
- Lookup views (`vw_allowlist`, `vw_denylist`, `vw_regex_allowlist`, `vw_regex_denylist`, `vw_gravity`, `vw_antigravity`) join entities to enabled groups via `LEFT JOIN` + `(<junction>.group_id IS NULL OR "group".enabled = 1)`. (`ORDER BY` was removed in `20_to_21.sql` to avoid temp B-tree sorts on every cache miss.)

### 3. Update Scheduling, CLI, API & `pihole-FTL.db` References
- **Scheduling (`advanced/Templates/pihole.cron`, `basic-install.sh:installCron`):** Cron job (not systemd timer) randomized at install time to Sunday `03:01`–`04:58` to prevent global thundering herds on blocklist hosts.
- **Signals & CLI (`pihole`, `advanced/Scripts/*.sh`):** `SIGHUP` (`reloaddns` flushes cache + reloads), `RTMIN` (`reloadlists` reloads lists without flushing cache), `SIGUSR2` (reopen logs after logrotate). CLI discovers API via CHAOS TXT `local.api.ftl`.
- **Verified API endpoints in `pi-hole-master`:** `GET/POST/DELETE auth`, `GET/POST dns/blocking` (`{blocking, timer}`), `GET/POST domains/{allow|deny}/{exact|regex}`, `POST domains:batchDelete`, `GET search/{domain}`, `POST action/flush/logs`, `POST action/flush/network`, `GET stats/summary`, `GET config/webserver/port`.
- **Verified `pihole-FTL.db` details in `pi-hole-master`:**
  - `advanced/Scripts/piholeDebug.sh` verifies one table: `message (timestamp, type, message, blob1, blob2, blob3, blob4, blob5)`.
  - `piholeLogFlush.sh` notes `POST action/flush/logs` drops the last 24h queries from memory & DB; `piholeNetworkFlush.sh` flushes FTL's network table.
- **Explicitly UNVERIFIED in `pi-hole-master` (resides in separate FTL C repo):**
  - `queries` table schema: **UNVERIFIED**
  - `query_storage` table schema: **UNVERIFIED**
  - `network` and `network_addresses` table schemas: **UNVERIFIED**
  - Dictionary tables (`client_by_id`, `domain_by_id`, `forward_by_id`, `addinfo_by_id`): **UNVERIFIED**
  - FTL `parseList` C internals, `gravity-db.c` `carray()` lookup statements, and full stats/history JSON response schemas: **UNVERIFIED**

---

## (c) Verified `gravity.db` v21 Schema Summary

- `"group"` (`id PK`, `enabled`, `name UNIQUE`, `date_added`, `date_modified`, `description`)
- `domainlist` (`id PK`, `type` [`0`=exact allow, `1`=exact deny, `2`=regex allow, `3`=regex deny], `domain`, `enabled`, `date_added`, `date_modified`, `comment`, `UNIQUE(domain, type)`)
- `adlist` (`id PK`, `address`, `enabled`, `date_added`, `date_modified`, `comment`, `date_updated`, `number`, `invalid_domains`, `status` [0–4], `abp_entries`, `type` [`0`=block, `1`=allow], `UNIQUE(address, type)`)
- `gravity` / `antigravity` (`domain`, `adlist_id FK`) — indexed post-load (`idx_gravity (domain, adlist_id)`).
- `client` (`id PK`, `ip UNIQUE`, `date_added`, `date_modified`, `comment`)
- `adlist_by_group`, `domainlist_by_group`, `client_by_group` (`WITHOUT ROWID` + reverse covering indexes)
- `info` (`property PK`, `value`, `WITHOUT ROWID`)

---

## (d) Subtle Edge Cases & Real-World Bugs Handled

1. **Concurrent UI/API edits during multi-minute list downloads:** `gravity_resync.sql` merges live config tables back in right before atomic swap so concurrent admin edits are never clobbered.
2. **Self-blocking adlist deadlock:** Detects when a list host is blocked by Pi-hole itself and resolves directly against `dns.upstreams[0]`.
3. **Dual conditional HTTP caching:** Uses both `ETag` (`If-None-Match`) and `If-Modified-Since` because `raw.githubusercontent.com` honors ETag while older hosts only honor `If-Modified-Since`.
4. **Backup bloat on SD cards:** Drops `gravity` + `antigravity` and runs `VACUUM` before rotating backups into `gravity_backups/gravity.db.{1..10}`.
5. **SQLite query-planner traps fixed across 21 migrations:** Removed `ORDER BY` from lookup views (`20_to_21.sql`), switched junctions to `WITHOUT ROWID` + covering indexes, bounded `ANALYZE` with `PRAGMA analysis_limit=1000`, and scoped `tr_*_update` triggers to `WHERE id = NEW.id` instead of matching by domain string.
6. **Privilege & injection hardening:** Non-root `setpriv` privilege drop, non-blocking `flock`, strict numeric regex validation before shell arithmetic, and literal string replacement instead of `sed` on file paths.

---

## (e) Recommendations & Proposed SQLite Schema for Vortex

### Worth Taking for Vortex
1. **Many-to-many groups (`filter_groups`, `blocklist_groups`, `filter_rule_groups`, `client_groups` with `WITHOUT ROWID` + protected Default group `0`):** Compiled into Vortex's lock-free in-memory `atomic.Pointer[filter.Snapshot]` so lookups remain O(labels) with zero SQLite queries on the hot path.
2. **Allowlist remote subscriptions (`list_type = 'block' | 'allow'`), dual `ETag` + `If-Modified-Since` + SHA-256 diffing, self-block bootstrap bypass, cached fallback, and jittered refresh schedule.**
3. **Separate `querylog.db` (WAL mode) for persistent query logs & multi-granularity rollups** *(explicit Vortex design extension since Pi-hole's `pihole-FTL.db` query schema is UNVERIFIED)*:
   - Interned lookup tables `ql_domains(id, domain UNIQUE)`, `ql_clients(id, ip UNIQUE, hostname, mac, last_seen)`, `ql_upstreams(id, address UNIQUE)`.
   - Compact `query_log(id, ts_ms, domain_id, client_id, upstream_id, qtype, protocol, status, rcode, latency_us, rule_source, rule_id)` written asynchronously in 500ms / 500-row batched transactions from a single writer goroutine, indexed on `(ts_ms DESC, id DESC)`, `(client_id, ts_ms DESC)`, `(domain_id, ts_ms DESC)`, `(status, ts_ms DESC)`.
   - Multi-granularity `stats_buckets(granularity, bucket_ts, ...)` (`60s` / `3600s` / `86400s`) and `stats_dimensions(granularity, bucket_ts, dim_type, dim_key, count)` (`qtype`, `protocol`, `rcode`, `upstream_id`) `WITHOUT ROWID` for fast 24h / 7d / 30d / 1y dashboard queries.
   - Chunked retention pruning (`DELETE ... LIMIT 50000`) to avoid long SQLite write locks.

### Not Worth Taking for Vortex
1. **Querying SQLite views on every DNS cache miss:** Vortex's in-memory `DomainSet` + `atomic.Pointer` snapshot is orders of magnitude faster.
2. **Dual-file `mv gravity.db_temp gravity.db` + `gravity_resync.sql`:** Single-binary Go WAL transactions + atomic in-memory pointer swaps eliminate dual-file resync races completely.
3. **Expanding millions of blocklist domains into individual SQLite rows:** Causes disk bloat and SD wear; keep compact gzipped list content + in-memory `DomainSet` / provenance index.
4. **Bash scripts, `cron`, `dig`/`curl` subprocesses, and SQL `AFTER INSERT` triggers for default groups:** Handle everything natively in Go goroutines, `net/http`, and explicit store transactions.
