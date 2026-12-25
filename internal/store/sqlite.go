package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// SQLiteStore implements Store backed by pure-Go SQLite (modernc.org/sqlite).
// Reads run on a bounded reader pool (db) while all writes are serialized through
// a single dedicated writer handle (writeDB, MaxOpenConns=1) with SQLITE_BUSY retry.
type SQLiteStore struct {
	db      *sql.DB
	writeDB *sql.DB
	writeMu sync.Mutex
}

func isMemorySQLiteDSN(dsn string) bool {
	return dsn == ":memory:" || strings.Contains(dsn, ":memory:") || strings.Contains(dsn, "mode=memory")
}

func sqliteDSNWithPragmas(dsn string) string {
	if isMemorySQLiteDSN(dsn) {
		return dsn
	}
	const params = "_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(ON)&_pragma=wal_autocheckpoint(1000)&_pragma=journal_size_limit(16777216)&_pragma=temp_store(MEMORY)"
	if strings.ContainsRune(dsn, '?') {
		return dsn + "&" + params
	}
	return dsn + "?" + params
}

// OpenSQLite opens (or creates) a SQLite database at dsn and runs schema migrations.
func OpenSQLite(dsn string, maxOpenConns int) (*SQLiteStore, error) {
	inMem := isMemorySQLiteDSN(dsn)
	if !inMem && !strings.HasPrefix(dsn, "file:") {
		dir := filepath.Dir(dsn)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, fmt.Errorf("create sqlite dir %s: %w", dir, err)
			}
		}
	}

	openDSN := sqliteDSNWithPragmas(dsn)
	writeDB, err := sql.Open("sqlite", openDSN)
	if err != nil {
		return nil, fmt.Errorf("open sqlite writer: %w", err)
	}
	// Dedicated single-connection writer eliminates reader-to-writer SQLITE_BUSY upgrade deadlocks.
	writeDB.SetMaxOpenConns(1)
	writeDB.SetMaxIdleConns(1)

	pragmas := []string{
		"PRAGMA busy_timeout=10000;",
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=NORMAL;",
		"PRAGMA wal_autocheckpoint=1000;",
		"PRAGMA journal_size_limit=16777216;",
		"PRAGMA foreign_keys=ON;",
		"PRAGMA temp_store=MEMORY;",
	}
	for _, p := range pragmas {
		if _, err := writeDB.Exec(p); err != nil {
			_ = writeDB.Close()
			return nil, fmt.Errorf("sqlite pragma %q: %w", p, err)
		}
	}

	readDB := writeDB
	if !inMem {
		readDB, err = sql.Open("sqlite", openDSN)
		if err != nil {
			_ = writeDB.Close()
			return nil, fmt.Errorf("open sqlite reader: %w", err)
		}
		if maxOpenConns <= 0 {
			maxOpenConns = 4
		}
		readDB.SetMaxOpenConns(maxOpenConns)
		readDB.SetMaxIdleConns(maxOpenConns)
		if err := readDB.Ping(); err != nil {
			_ = readDB.Close()
			_ = writeDB.Close()
			return nil, fmt.Errorf("ping sqlite reader: %w", err)
		}
	}

	s := &SQLiteStore{db: readDB, writeDB: writeDB}
	if err := s.migrate(); err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("sqlite migrate: %w", err)
	}
	return s, nil
}

func isSQLiteBusyErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "sqlite_busy") || strings.Contains(msg, "database is locked") || strings.Contains(msg, "database table is locked")
}

func retryBackoffSleep(ctx context.Context, attempt int) error {
	base := time.Duration(15<<attempt) * time.Millisecond
	if base > 400*time.Millisecond {
		base = 400 * time.Millisecond
	}
	jitter := time.Duration(rand.Int64N(int64(base/2 + 1)))
	t := time.NewTimer(base + jitter)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (s *SQLiteStore) execWrite(ctx context.Context, query string, args ...any) (sql.Result, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	var (
		res sql.Result
		err error
	)
	for attempt := 0; attempt < 6; attempt++ {
		res, err = s.writeDB.ExecContext(ctx, query, args...)
		if err == nil || !isSQLiteBusyErr(err) {
			return res, err
		}
		if serr := retryBackoffSleep(ctx, attempt); serr != nil {
			return nil, err
		}
	}
	return res, err
}

func (s *SQLiteStore) withWriteTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	var lastErr error
	for attempt := 0; attempt < 6; attempt++ {
		tx, err := s.writeDB.BeginTx(ctx, nil)
		if err != nil {
			if !isSQLiteBusyErr(err) {
				return err
			}
			lastErr = err
			if serr := retryBackoffSleep(ctx, attempt); serr != nil {
				return lastErr
			}
			continue
		}
		err = fn(tx)
		if err != nil {
			_ = tx.Rollback()
			if !isSQLiteBusyErr(err) {
				return err
			}
			lastErr = err
			if serr := retryBackoffSleep(ctx, attempt); serr != nil {
				return lastErr
			}
			continue
		}
		if cerr := tx.Commit(); cerr != nil {
			if !isSQLiteBusyErr(cerr) {
				return cerr
			}
			lastErr = cerr
			if serr := retryBackoffSleep(ctx, attempt); serr != nil {
				return lastErr
			}
			continue
		}
		return nil
	}
	return lastErr
}

func (s *SQLiteStore) migrate() error {
	const schema = `
CREATE TABLE IF NOT EXISTS zones (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL,
	type TEXT NOT NULL DEFAULT 'primary',
	view TEXT NOT NULL DEFAULT '',
	serial INTEGER NOT NULL DEFAULT 1,
	primary_ns TEXT NOT NULL DEFAULT '',
	admin_email TEXT NOT NULL DEFAULT '',
	refresh INTEGER NOT NULL DEFAULT 3600,
	retry INTEGER NOT NULL DEFAULT 600,
	expire INTEGER NOT NULL DEFAULT 604800,
	min_ttl INTEGER NOT NULL DEFAULT 300,
	master_addr TEXT NOT NULL DEFAULT '',
	allow_transfer_json TEXT NOT NULL DEFAULT '[]',
	notify_targets_json TEXT NOT NULL DEFAULT '[]',
	tsig_key_name TEXT NOT NULL DEFAULT '',
	dnssec_enabled INTEGER NOT NULL DEFAULT 0,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	UNIQUE(name, view)
);

CREATE TABLE IF NOT EXISTS records (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	zone_id INTEGER NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
	name TEXT NOT NULL,
	type TEXT NOT NULL,
	ttl INTEGER NOT NULL DEFAULT 300,
	value TEXT NOT NULL,
	priority INTEGER NOT NULL DEFAULT 0,
	weight INTEGER NOT NULL DEFAULT 0,
	port INTEGER NOT NULL DEFAULT 0,
	disabled INTEGER NOT NULL DEFAULT 0,
	comment TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_records_zone_name_type ON records(zone_id, name, type);

CREATE TABLE IF NOT EXISTS zone_changes (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	zone_id INTEGER NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
	from_serial INTEGER NOT NULL,
	to_serial INTEGER NOT NULL,
	action TEXT NOT NULL,
	record_name TEXT NOT NULL,
	record_type TEXT NOT NULL,
	record_ttl INTEGER NOT NULL,
	record_data TEXT NOT NULL,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_zone_changes_zone_serial ON zone_changes(zone_id, from_serial);

CREATE TABLE IF NOT EXISTS dnssec_keys (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	zone_id INTEGER NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
	key_tag INTEGER NOT NULL,
	algorithm INTEGER NOT NULL,
	flags INTEGER NOT NULL,
	private_pem TEXT NOT NULL,
	public_key TEXT NOT NULL,
	ds_record TEXT NOT NULL,
	active INTEGER NOT NULL DEFAULT 1,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_dnssec_keys_zone ON dnssec_keys(zone_id);

CREATE TABLE IF NOT EXISTS tsig_keys (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL UNIQUE,
	algorithm TEXT NOT NULL DEFAULT 'hmac-sha256.',
	secret TEXT NOT NULL,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS filter_groups (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL UNIQUE,
	description TEXT NOT NULL DEFAULT '',
	enabled INTEGER NOT NULL DEFAULT 1,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
INSERT OR IGNORE INTO filter_groups (id, name, description, enabled)
VALUES (0, 'Default', 'Default filter group applied to unassigned clients', 1);

CREATE TABLE IF NOT EXISTS blocklists (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL,
	url TEXT NOT NULL UNIQUE,
	format TEXT NOT NULL DEFAULT 'hosts',
	list_type TEXT NOT NULL DEFAULT 'block',
	enabled INTEGER NOT NULL DEFAULT 1,
	rule_count INTEGER NOT NULL DEFAULT 0,
	etag TEXT NOT NULL DEFAULT '',
	last_modified TEXT NOT NULL DEFAULT '',
	sha256 TEXT NOT NULL DEFAULT '',
	last_updated DATETIME,
	last_error TEXT NOT NULL DEFAULT '',
	content TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS dns_rewrites (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	domain TEXT NOT NULL,
	answer TEXT NOT NULL,
	comment TEXT NOT NULL DEFAULT '',
	enabled INTEGER NOT NULL DEFAULT 1,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS filter_rules (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	action TEXT NOT NULL,
	pattern TEXT NOT NULL,
	match_type TEXT NOT NULL DEFAULT 'exact',
	group_id INTEGER NOT NULL DEFAULT 0,
	comment TEXT NOT NULL DEFAULT '',
	enabled INTEGER NOT NULL DEFAULT 1,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS client_policies (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL,
	identifier TEXT NOT NULL UNIQUE,
	group_id INTEGER NOT NULL DEFAULT 0,
	filtering_enabled INTEGER NOT NULL DEFAULT 1,
	safe_search INTEGER NOT NULL DEFAULT 0,
	parental_categories_json TEXT NOT NULL DEFAULT '[]',
	blocked_services_json TEXT NOT NULL DEFAULT '[]',
	block_mode TEXT NOT NULL DEFAULT '',
	custom_upstreams_json TEXT NOT NULL DEFAULT '[]',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS blocklist_groups (
	blocklist_id INTEGER NOT NULL REFERENCES blocklists(id) ON DELETE CASCADE,
	group_id INTEGER NOT NULL REFERENCES filter_groups(id) ON DELETE CASCADE,
	PRIMARY KEY (blocklist_id, group_id)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS filter_rule_groups (
	rule_id INTEGER NOT NULL REFERENCES filter_rules(id) ON DELETE CASCADE,
	group_id INTEGER NOT NULL REFERENCES filter_groups(id) ON DELETE CASCADE,
	PRIMARY KEY (rule_id, group_id)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS client_groups (
	client_id INTEGER NOT NULL REFERENCES client_policies(id) ON DELETE CASCADE,
	group_id INTEGER NOT NULL REFERENCES filter_groups(id) ON DELETE CASCADE,
	PRIMARY KEY (client_id, group_id)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS users (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	username TEXT NOT NULL UNIQUE,
	password_hash TEXT NOT NULL,
	role TEXT NOT NULL DEFAULT 'admin',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS api_tokens (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL,
	token_hash TEXT NOT NULL UNIQUE,
	prefix TEXT NOT NULL,
	role TEXT NOT NULL DEFAULT 'admin',
	expires_at DATETIME,
	last_used_at DATETIME,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS cluster_nodes (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	role TEXT NOT NULL,
	advertise_url TEXT NOT NULL,
	status TEXT NOT NULL,
	version TEXT NOT NULL DEFAULT '',
	zone_count INTEGER NOT NULL DEFAULT 0,
	rule_count INTEGER NOT NULL DEFAULT 0,
	qps REAL NOT NULL DEFAULT 0,
	last_seen DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS timeseries_buckets (
	timestamp DATETIME PRIMARY KEY,
	total_queries INTEGER NOT NULL,
	blocked INTEGER NOT NULL,
	cached INTEGER NOT NULL,
	forwarded INTEGER NOT NULL,
	authoritative INTEGER NOT NULL,
	avg_latency_ms REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS timeseries_rollups (
	granularity TEXT NOT NULL,
	timestamp DATETIME NOT NULL,
	total_queries INTEGER NOT NULL,
	blocked INTEGER NOT NULL,
	cached INTEGER NOT NULL,
	forwarded INTEGER NOT NULL,
	authoritative INTEGER NOT NULL,
	avg_latency_ms REAL NOT NULL,
	PRIMARY KEY (granularity, timestamp)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS settings (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
`
	if _, err := s.writeDB.Exec(schema); err != nil {
		return err
	}
	// Idempotent column migrations for existing databases.
	_, _ = s.writeDB.Exec(`ALTER TABLE zones ADD COLUMN tsig_key_name TEXT NOT NULL DEFAULT ''`)
	_, _ = s.writeDB.Exec(`ALTER TABLE blocklists ADD COLUMN list_type TEXT NOT NULL DEFAULT 'block'`)
	_, _ = s.writeDB.Exec(`ALTER TABLE blocklists ADD COLUMN etag TEXT NOT NULL DEFAULT ''`)
	_, _ = s.writeDB.Exec(`ALTER TABLE blocklists ADD COLUMN last_modified TEXT NOT NULL DEFAULT ''`)
	_, _ = s.writeDB.Exec(`ALTER TABLE blocklists ADD COLUMN sha256 TEXT NOT NULL DEFAULT ''`)
	_, _ = s.writeDB.Exec(`ALTER TABLE blocklists ADD COLUMN state TEXT NOT NULL DEFAULT 'idle'`)
	_, _ = s.writeDB.Exec(`ALTER TABLE blocklists ADD COLUMN last_success_at DATETIME`)
	_, _ = s.writeDB.Exec(`ALTER TABLE blocklists ADD COLUMN last_attempt_at DATETIME`)
	_, _ = s.writeDB.Exec(`ALTER TABLE blocklists ADD COLUMN next_retry_at DATETIME`)
	_, _ = s.writeDB.Exec(`ALTER TABLE blocklists ADD COLUMN last_error_friendly TEXT NOT NULL DEFAULT ''`)
	_, _ = s.writeDB.Exec(`ALTER TABLE blocklists ADD COLUMN consec_failures INTEGER NOT NULL DEFAULT 0`)
	_, _ = s.writeDB.Exec(`ALTER TABLE client_policies ADD COLUMN aaaa_policy TEXT NOT NULL DEFAULT ''`)
	_, _ = s.writeDB.Exec(`ALTER TABLE client_policies ADD COLUMN blocked_services_json TEXT NOT NULL DEFAULT '[]'`)
	// Ensure protected Default group 0 exists and backfill legacy rows into WITHOUT ROWID junctions.
	_, _ = s.writeDB.Exec(`INSERT OR IGNORE INTO filter_groups (id, name, description, enabled) VALUES (0, 'Default', 'Default filter group applied to unassigned clients', 1)`)
	_, _ = s.writeDB.Exec(`INSERT OR IGNORE INTO blocklist_groups (blocklist_id, group_id) SELECT id, 0 FROM blocklists WHERE id NOT IN (SELECT blocklist_id FROM blocklist_groups)`)
	_, _ = s.writeDB.Exec(`INSERT OR IGNORE INTO filter_rule_groups (rule_id, group_id) SELECT id, CASE WHEN EXISTS(SELECT 1 FROM filter_groups WHERE id = filter_rules.group_id) THEN filter_rules.group_id ELSE 0 END FROM filter_rules WHERE id NOT IN (SELECT rule_id FROM filter_rule_groups)`)
	_, _ = s.writeDB.Exec(`INSERT OR IGNORE INTO client_groups (client_id, group_id) SELECT id, CASE WHEN EXISTS(SELECT 1 FROM filter_groups WHERE id = client_policies.group_id) THEN client_policies.group_id ELSE 0 END FROM client_policies WHERE id NOT IN (SELECT client_id FROM client_groups)`)
	return nil
}

func (s *SQLiteStore) Ping(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

func (s *SQLiteStore) Close() error {
	var err1, err2 error
	if s.writeDB != nil && s.writeDB != s.db {
		err1 = s.writeDB.Close()
	}
	if s.db != nil {
		err2 = s.db.Close()
	}
	if err1 != nil {
		return err1
	}
	return err2
}

func marshalStringSlice(in []string) string {
	if len(in) == 0 {
		return "[]"
	}
	b, _ := json.Marshal(in)
	return string(b)
}

func unmarshalStringSlice(raw string) []string {
	if raw == "" || raw == "[]" {
		return nil
	}
	var out []string
	_ = json.Unmarshal([]byte(raw), &out)
	return out
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func isUniqueErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "UNIQUE constraint failed") || strings.Contains(msg, "constraint failed")
}

// --- Zones ---

func (s *SQLiteStore) ListZones(ctx context.Context) ([]Zone, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, type, view, serial, primary_ns, admin_email, refresh, retry, expire, min_ttl,
		       master_addr, allow_transfer_json, notify_targets_json, tsig_key_name, dnssec_enabled, created_at, updated_at
		FROM zones ORDER BY name ASC, view ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var zones []Zone
	for rows.Next() {
		z, err := scanZone(rows)
		if err != nil {
			return nil, err
		}
		zones = append(zones, z)
	}
	return zones, rows.Err()
}

func (s *SQLiteStore) GetZone(ctx context.Context, id int64) (*Zone, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, name, type, view, serial, primary_ns, admin_email, refresh, retry, expire, min_ttl,
		       master_addr, allow_transfer_json, notify_targets_json, tsig_key_name, dnssec_enabled, created_at, updated_at
		FROM zones WHERE id = ?`, id)
	z, err := scanZone(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &z, nil
}

func (s *SQLiteStore) GetZoneByName(ctx context.Context, name, view string) (*Zone, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, name, type, view, serial, primary_ns, admin_email, refresh, retry, expire, min_ttl,
		       master_addr, allow_transfer_json, notify_targets_json, tsig_key_name, dnssec_enabled, created_at, updated_at
		FROM zones WHERE name = ? AND view = ?`, name, view)
	z, err := scanZone(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &z, nil
}

type scannable interface {
	Scan(dest ...any) error
}

func scanZone(row scannable) (Zone, error) {
	var z Zone
	var allowJSON, notifyJSON string
	var dnssec int
	err := row.Scan(
		&z.ID, &z.Name, &z.Type, &z.View, &z.Serial, &z.PrimaryNS, &z.AdminEmail,
		&z.Refresh, &z.Retry, &z.Expire, &z.MinTTL, &z.MasterAddr,
		&allowJSON, &notifyJSON, &z.TSIGKeyName, &dnssec, &z.CreatedAt, &z.UpdatedAt,
	)
	if err != nil {
		return z, err
	}
	z.AllowTransfer = unmarshalStringSlice(allowJSON)
	z.NotifyTargets = unmarshalStringSlice(notifyJSON)
	z.DNSSECEnabled = dnssec != 0
	return z, nil
}

func (s *SQLiteStore) CreateZone(ctx context.Context, z *Zone) error {
	now := time.Now().UTC()
	if z.Type == "" {
		z.Type = "primary"
	}
	if z.Serial == 0 {
		z.Serial = defaultSerial(now)
	}
	if z.Refresh == 0 {
		z.Refresh = 3600
	}
	if z.Retry == 0 {
		z.Retry = 600
	}
	if z.Expire == 0 {
		z.Expire = 604800
	}
	if z.MinTTL == 0 {
		z.MinTTL = 300
	}
	res, err := s.execWrite(ctx, `
		INSERT INTO zones (name, type, view, serial, primary_ns, admin_email, refresh, retry, expire, min_ttl,
		                   master_addr, allow_transfer_json, notify_targets_json, tsig_key_name, dnssec_enabled, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		z.Name, z.Type, z.View, z.Serial, z.PrimaryNS, z.AdminEmail, z.Refresh, z.Retry, z.Expire, z.MinTTL,
		z.MasterAddr, marshalStringSlice(z.AllowTransfer), marshalStringSlice(z.NotifyTargets), z.TSIGKeyName,
		boolToInt(z.DNSSECEnabled), now, now,
	)
	if err != nil {
		if isUniqueErr(err) {
			return ErrConflict
		}
		return err
	}
	id, _ := res.LastInsertId()
	z.ID = id
	z.CreatedAt = now
	z.UpdatedAt = now
	return nil
}

func (s *SQLiteStore) UpdateZone(ctx context.Context, z *Zone) error {
	now := time.Now().UTC()
	res, err := s.execWrite(ctx, `
		UPDATE zones
		SET name=?, type=?, view=?, serial=?, primary_ns=?, admin_email=?, refresh=?, retry=?, expire=?, min_ttl=?,
		    master_addr=?, allow_transfer_json=?, notify_targets_json=?, tsig_key_name=?, dnssec_enabled=?, updated_at=?
		WHERE id=?`,
		z.Name, z.Type, z.View, z.Serial, z.PrimaryNS, z.AdminEmail, z.Refresh, z.Retry, z.Expire, z.MinTTL,
		z.MasterAddr, marshalStringSlice(z.AllowTransfer), marshalStringSlice(z.NotifyTargets), z.TSIGKeyName,
		boolToInt(z.DNSSECEnabled), now, z.ID,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	z.UpdatedAt = now
	return nil
}

func (s *SQLiteStore) DeleteZone(ctx context.Context, id int64) error {
	res, err := s.execWrite(ctx, `DELETE FROM zones WHERE id=?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- Records ---

func (s *SQLiteStore) ListRecords(ctx context.Context, zoneID int64) ([]Record, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, zone_id, name, type, ttl, value, priority, weight, port, disabled, comment, created_at, updated_at
		FROM records WHERE zone_id = ? ORDER BY name ASC, type ASC, id ASC`, zoneID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var recs []Record
	for rows.Next() {
		r, err := scanRecord(rows)
		if err != nil {
			return nil, err
		}
		recs = append(recs, r)
	}
	return recs, rows.Err()
}

func (s *SQLiteStore) GetRecord(ctx context.Context, id int64) (*Record, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, zone_id, name, type, ttl, value, priority, weight, port, disabled, comment, created_at, updated_at
		FROM records WHERE id = ?`, id)
	r, err := scanRecord(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func scanRecord(row scannable) (Record, error) {
	var r Record
	var disabled int
	err := row.Scan(
		&r.ID, &r.ZoneID, &r.Name, &r.Type, &r.TTL, &r.Value,
		&r.Priority, &r.Weight, &r.Port, &disabled, &r.Comment, &r.CreatedAt, &r.UpdatedAt,
	)
	r.Disabled = disabled != 0
	return r, err
}

func (s *SQLiteStore) CreateRecord(ctx context.Context, r *Record) error {
	now := time.Now().UTC()
	if r.TTL == 0 {
		r.TTL = 300
	}
	res, err := s.execWrite(ctx, `
		INSERT INTO records (zone_id, name, type, ttl, value, priority, weight, port, disabled, comment, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ZoneID, r.Name, strings.ToUpper(r.Type), r.TTL, r.Value, r.Priority, r.Weight, r.Port,
		boolToInt(r.Disabled), r.Comment, now, now,
	)
	if err != nil {
		return err
	}
	id, _ := res.LastInsertId()
	r.ID = id
	r.CreatedAt = now
	r.UpdatedAt = now
	return nil
}

func (s *SQLiteStore) UpdateRecord(ctx context.Context, r *Record) error {
	now := time.Now().UTC()
	res, err := s.execWrite(ctx, `
		UPDATE records
		SET name=?, type=?, ttl=?, value=?, priority=?, weight=?, port=?, disabled=?, comment=?, updated_at=?
		WHERE id=?`,
		r.Name, strings.ToUpper(r.Type), r.TTL, r.Value, r.Priority, r.Weight, r.Port,
		boolToInt(r.Disabled), r.Comment, now, r.ID,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	r.UpdatedAt = now
	return nil
}

func (s *SQLiteStore) DeleteRecord(ctx context.Context, id int64) error {
	res, err := s.execWrite(ctx, `DELETE FROM records WHERE id=?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) ReplaceZoneRecords(ctx context.Context, zoneID int64, serial uint32, records []Record) error {
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM records WHERE zone_id = ?`, zoneID); err != nil {
			return err
		}
		now := time.Now().UTC()
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO records (zone_id, name, type, ttl, value, priority, weight, port, disabled, comment, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer stmt.Close()

		for _, r := range records {
			if _, err := stmt.ExecContext(ctx,
				zoneID, r.Name, strings.ToUpper(r.Type), r.TTL, r.Value, r.Priority, r.Weight, r.Port,
				boolToInt(r.Disabled), r.Comment, now, now,
			); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `UPDATE zones SET serial = ?, updated_at = ? WHERE id = ?`, serial, now, zoneID)
		return err
	})
}

// --- Zone Changes (IXFR journal) ---

func (s *SQLiteStore) AppendZoneChanges(ctx context.Context, changes []ZoneChange) error {
	if len(changes) == 0 {
		return nil
	}
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		now := time.Now().UTC()
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO zone_changes (zone_id, from_serial, to_serial, action, record_name, record_type, record_ttl, record_data, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, c := range changes {
			if _, err := stmt.ExecContext(ctx, c.ZoneID, c.FromSerial, c.ToSerial, c.Action, c.RecordName, c.RecordType, c.RecordTTL, c.RecordData, now); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *SQLiteStore) ListZoneChangesSince(ctx context.Context, zoneID int64, fromSerial uint32) ([]ZoneChange, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, zone_id, from_serial, to_serial, action, record_name, record_type, record_ttl, record_data, created_at
		FROM zone_changes WHERE zone_id = ? AND from_serial >= ? ORDER BY to_serial ASC, id ASC`, zoneID, fromSerial)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ZoneChange
	for rows.Next() {
		var c ZoneChange
		if err := rows.Scan(&c.ID, &c.ZoneID, &c.FromSerial, &c.ToSerial, &c.Action, &c.RecordName, &c.RecordType, &c.RecordTTL, &c.RecordData, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// --- DNSSEC Keys ---

func (s *SQLiteStore) ListDNSSECKeys(ctx context.Context, zoneID int64) ([]DNSSECKey, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, zone_id, key_tag, algorithm, flags, private_pem, public_key, ds_record, active, created_at
		FROM dnssec_keys WHERE zone_id = ? ORDER BY flags DESC, id ASC`, zoneID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DNSSECKey
	for rows.Next() {
		var k DNSSECKey
		var active int
		if err := rows.Scan(&k.ID, &k.ZoneID, &k.KeyTag, &k.Algorithm, &k.Flags, &k.PrivatePEM, &k.PublicKey, &k.DSRecord, &active, &k.CreatedAt); err != nil {
			return nil, err
		}
		k.Active = active != 0
		out = append(out, k)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) SaveDNSSECKey(ctx context.Context, k *DNSSECKey) error {
	now := time.Now().UTC()
	res, err := s.execWrite(ctx, `
		INSERT INTO dnssec_keys (zone_id, key_tag, algorithm, flags, private_pem, public_key, ds_record, active, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		k.ZoneID, k.KeyTag, k.Algorithm, k.Flags, k.PrivatePEM, k.PublicKey, k.DSRecord, boolToInt(k.Active), now,
	)
	if err != nil {
		return err
	}
	id, _ := res.LastInsertId()
	k.ID = id
	k.CreatedAt = now
	return nil
}

// --- Filter Groups (Many-to-Many) ---

func (s *SQLiteStore) ListFilterGroups(ctx context.Context) ([]FilterGroup, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, description, enabled, created_at
		FROM filter_groups ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FilterGroup
	for rows.Next() {
		var g FilterGroup
		var enabled int
		if err := rows.Scan(&g.ID, &g.Name, &g.Description, &enabled, &g.CreatedAt); err != nil {
			return nil, err
		}
		g.Enabled = enabled != 0
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetFilterGroup(ctx context.Context, id int64) (*FilterGroup, error) {
	var g FilterGroup
	var enabled int
	err := s.db.QueryRowContext(ctx, `
		SELECT id, name, description, enabled, created_at
		FROM filter_groups WHERE id = ?`, id).Scan(&g.ID, &g.Name, &g.Description, &enabled, &g.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	g.Enabled = enabled != 0
	return &g, nil
}

func (s *SQLiteStore) CreateFilterGroup(ctx context.Context, g *FilterGroup) error {
	now := time.Now().UTC()
	res, err := s.execWrite(ctx, `
		INSERT INTO filter_groups (name, description, enabled, created_at)
		VALUES (?, ?, ?, ?)`,
		g.Name, g.Description, boolToInt(g.Enabled), now,
	)
	if err != nil {
		if isUniqueErr(err) {
			return ErrConflict
		}
		return err
	}
	id, _ := res.LastInsertId()
	g.ID = id
	g.CreatedAt = now
	return nil
}

func (s *SQLiteStore) UpdateFilterGroup(ctx context.Context, g *FilterGroup) error {
	res, err := s.execWrite(ctx, `
		UPDATE filter_groups SET name=?, description=?, enabled=? WHERE id=?`,
		g.Name, g.Description, boolToInt(g.Enabled), g.ID,
	)
	if err != nil {
		if isUniqueErr(err) {
			return ErrConflict
		}
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) DeleteFilterGroup(ctx context.Context, id int64) error {
	if id == 0 {
		return ErrProtected
	}
	res, err := s.execWrite(ctx, `DELETE FROM filter_groups WHERE id=?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) loadJunctionGroups(ctx context.Context, table, idCol string) (map[int64][]int64, error) {
	rows, err := s.db.QueryContext(ctx, fmt.Sprintf(`SELECT %s, group_id FROM %s ORDER BY %s ASC, group_id ASC`, idCol, table, idCol))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[int64][]int64)
	for rows.Next() {
		var ownerID, groupID int64
		if err := rows.Scan(&ownerID, &groupID); err != nil {
			return nil, err
		}
		out[ownerID] = append(out[ownerID], groupID)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) setJunctionGroups(ctx context.Context, tx *sql.Tx, table, idCol string, ownerID int64, groupIDs []int64) error {
	if _, err := tx.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %s WHERE %s = ?`, table, idCol), ownerID); err != nil {
		return err
	}
	seen := make(map[int64]struct{}, len(groupIDs))
	for _, gid := range groupIDs {
		if _, dup := seen[gid]; dup {
			continue
		}
		seen[gid] = struct{}{}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf(`INSERT OR IGNORE INTO %s (%s, group_id) VALUES (?, ?)`, table, idCol), ownerID, gid); err != nil {
			return err
		}
	}
	return nil
}

func normalizeGroupIDs(ids []int64, legacyGroupID int64) []int64 {
	if len(ids) == 0 {
		return []int64{legacyGroupID}
	}
	seen := make(map[int64]struct{}, len(ids))
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

// --- Blocklists ---

func (s *SQLiteStore) ListBlocklists(ctx context.Context) ([]Blocklist, error) {
	groupMap, err := s.loadJunctionGroups(ctx, "blocklist_groups", "blocklist_id")
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, url, format, list_type, enabled, state, rule_count, etag, last_modified, sha256,
		       last_updated, last_success_at, last_attempt_at, next_retry_at, last_error, last_error_friendly,
		       consec_failures, content, created_at
		FROM blocklists ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Blocklist
	for rows.Next() {
		b, err := scanBlocklist(rows)
		if err != nil {
			return nil, err
		}
		if gids := groupMap[b.ID]; len(gids) > 0 {
			b.GroupIDs = gids
		} else {
			b.GroupIDs = []int64{0}
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetBlocklist(ctx context.Context, id int64) (*Blocklist, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, name, url, format, list_type, enabled, state, rule_count, etag, last_modified, sha256,
		       last_updated, last_success_at, last_attempt_at, next_retry_at, last_error, last_error_friendly,
		       consec_failures, content, created_at
		FROM blocklists WHERE id = ?`, id)
	b, err := scanBlocklist(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if groupMap, gerr := s.loadJunctionGroups(ctx, "blocklist_groups", "blocklist_id"); gerr == nil {
		if gids := groupMap[b.ID]; len(gids) > 0 {
			b.GroupIDs = gids
		} else {
			b.GroupIDs = []int64{0}
		}
	}
	return &b, nil
}

func scanBlocklist(row scannable) (Blocklist, error) {
	var b Blocklist
	var enabled int
	var lastUpdated, lastSuccess, lastAttempt, nextRetry sql.NullTime
	err := row.Scan(
		&b.ID, &b.Name, &b.URL, &b.Format, &b.ListType, &enabled, &b.State, &b.RuleCount,
		&b.ETag, &b.LastModified, &b.SHA256, &lastUpdated, &lastSuccess, &lastAttempt, &nextRetry,
		&b.LastError, &b.LastErrorFriendly, &b.ConsecFailures, &b.Content, &b.CreatedAt,
	)
	b.Enabled = enabled != 0
	if b.ListType == "" {
		b.ListType = "block"
	}
	if lastUpdated.Valid {
		t := lastUpdated.Time
		b.LastUpdated = &t
	}
	if lastSuccess.Valid {
		t := lastSuccess.Time
		b.LastSuccessAt = &t
	} else if b.LastUpdated != nil && b.RuleCount > 0 {
		t := *b.LastUpdated
		b.LastSuccessAt = &t
	}
	if lastAttempt.Valid {
		t := lastAttempt.Time
		b.LastAttemptAt = &t
	}
	if nextRetry.Valid {
		t := nextRetry.Time
		b.NextRetryAt = &t
	}
	if b.State == "" || b.State == "idle" {
		if !b.Enabled {
			b.State = "disabled"
		} else if b.LastError != "" {
			b.State = "failed"
		} else if b.RuleCount > 0 || b.LastSuccessAt != nil {
			b.State = "ok"
		} else {
			b.State = "idle"
		}
	}
	return b, err
}

func (s *SQLiteStore) CreateBlocklist(ctx context.Context, b *Blocklist) error {
	now := time.Now().UTC()
	if b.Format == "" {
		b.Format = "hosts"
	}
	if !strings.EqualFold(b.ListType, "allow") {
		b.ListType = "block"
	} else {
		b.ListType = "allow"
	}
	if b.State == "" {
		if !b.Enabled {
			b.State = "disabled"
		} else if b.RuleCount > 0 {
			b.State = "ok"
		} else {
			b.State = "downloading"
		}
	}
	b.GroupIDs = normalizeGroupIDs(b.GroupIDs, 0)

	var id int64
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
			INSERT INTO blocklists (name, url, format, list_type, enabled, state, rule_count, etag, last_modified, sha256,
			                        last_updated, last_success_at, last_attempt_at, next_retry_at, last_error, last_error_friendly,
			                        consec_failures, content, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			b.Name, b.URL, b.Format, b.ListType, boolToInt(b.Enabled), b.State, b.RuleCount,
			b.ETag, b.LastModified, b.SHA256, b.LastUpdated, b.LastSuccessAt, b.LastAttemptAt, b.NextRetryAt,
			b.LastError, b.LastErrorFriendly, b.ConsecFailures, b.Content, now,
		)
		if err != nil {
			if isUniqueErr(err) {
				return ErrConflict
			}
			return err
		}
		id, _ = res.LastInsertId()
		return s.setJunctionGroups(ctx, tx, "blocklist_groups", "blocklist_id", id, b.GroupIDs)
	})
	if err != nil {
		return err
	}
	b.ID = id
	b.CreatedAt = now
	return nil
}

func (s *SQLiteStore) UpdateBlocklist(ctx context.Context, b *Blocklist) error {
	if !strings.EqualFold(b.ListType, "allow") {
		b.ListType = "block"
	} else {
		b.ListType = "allow"
	}
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
			UPDATE blocklists SET name=?, url=?, format=?, list_type=?, enabled=?, state=?, rule_count=?, etag=?, last_modified=?, sha256=?,
			                      last_updated=?, last_success_at=?, last_attempt_at=?, next_retry_at=?, last_error=?, last_error_friendly=?,
			                      consec_failures=?, content=?
			WHERE id=?`,
			b.Name, b.URL, b.Format, b.ListType, boolToInt(b.Enabled), b.State, b.RuleCount,
			b.ETag, b.LastModified, b.SHA256, b.LastUpdated, b.LastSuccessAt, b.LastAttemptAt, b.NextRetryAt,
			b.LastError, b.LastErrorFriendly, b.ConsecFailures, b.Content, b.ID,
		)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return ErrNotFound
		}
		if len(b.GroupIDs) > 0 {
			b.GroupIDs = normalizeGroupIDs(b.GroupIDs, 0)
			if err := s.setJunctionGroups(ctx, tx, "blocklist_groups", "blocklist_id", b.ID, b.GroupIDs); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *SQLiteStore) DeleteBlocklist(ctx context.Context, id int64) error {
	res, err := s.execWrite(ctx, `DELETE FROM blocklists WHERE id=?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- Filter Rules ---

func (s *SQLiteStore) ListFilterRules(ctx context.Context) ([]FilterRule, error) {
	groupMap, err := s.loadJunctionGroups(ctx, "filter_rule_groups", "rule_id")
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, action, pattern, match_type, group_id, comment, enabled, created_at
		FROM filter_rules ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FilterRule
	for rows.Next() {
		var r FilterRule
		var enabled int
		if err := rows.Scan(&r.ID, &r.Action, &r.Pattern, &r.MatchType, &r.GroupID, &r.Comment, &enabled, &r.CreatedAt); err != nil {
			return nil, err
		}
		r.Enabled = enabled != 0
		if gids := groupMap[r.ID]; len(gids) > 0 {
			r.GroupIDs = gids
			r.GroupID = gids[0]
		} else {
			r.GroupIDs = []int64{r.GroupID}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) CreateFilterRule(ctx context.Context, r *FilterRule) error {
	now := time.Now().UTC()
	if r.MatchType == "" {
		r.MatchType = "exact"
	}
	r.GroupIDs = normalizeGroupIDs(r.GroupIDs, r.GroupID)
	r.GroupID = r.GroupIDs[0]

	var id int64
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
			INSERT INTO filter_rules (action, pattern, match_type, group_id, comment, enabled, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?)`,
			r.Action, r.Pattern, r.MatchType, r.GroupID, r.Comment, boolToInt(r.Enabled), now,
		)
		if err != nil {
			return err
		}
		id, _ = res.LastInsertId()
		return s.setJunctionGroups(ctx, tx, "filter_rule_groups", "rule_id", id, r.GroupIDs)
	})
	if err != nil {
		return err
	}
	r.ID = id
	r.CreatedAt = now
	return nil
}

func (s *SQLiteStore) UpdateFilterRule(ctx context.Context, r *FilterRule) error {
	r.GroupIDs = normalizeGroupIDs(r.GroupIDs, r.GroupID)
	r.GroupID = r.GroupIDs[0]

	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
			UPDATE filter_rules SET action=?, pattern=?, match_type=?, group_id=?, comment=?, enabled=? WHERE id=?`,
			r.Action, r.Pattern, r.MatchType, r.GroupID, r.Comment, boolToInt(r.Enabled), r.ID,
		)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return ErrNotFound
		}
		return s.setJunctionGroups(ctx, tx, "filter_rule_groups", "rule_id", r.ID, r.GroupIDs)
	})
}

func (s *SQLiteStore) DeleteFilterRule(ctx context.Context, id int64) error {
	res, err := s.execWrite(ctx, `DELETE FROM filter_rules WHERE id=?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- DNS Rewrites ---

func (s *SQLiteStore) ListDNSRewrites(ctx context.Context) ([]DNSRewrite, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, domain, answer, comment, enabled, created_at
		FROM dns_rewrites ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DNSRewrite
	for rows.Next() {
		var rw DNSRewrite
		var enabled int
		if err := rows.Scan(&rw.ID, &rw.Domain, &rw.Answer, &rw.Comment, &enabled, &rw.CreatedAt); err != nil {
			return nil, err
		}
		rw.Enabled = enabled != 0
		out = append(out, rw)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) CreateDNSRewrite(ctx context.Context, rw *DNSRewrite) error {
	now := time.Now().UTC()
	res, err := s.execWrite(ctx, `
		INSERT INTO dns_rewrites (domain, answer, comment, enabled, created_at)
		VALUES (?, ?, ?, ?, ?)`,
		strings.ToLower(strings.TrimSpace(rw.Domain)), strings.TrimSpace(rw.Answer), rw.Comment, boolToInt(rw.Enabled), now,
	)
	if err != nil {
		return err
	}
	id, _ := res.LastInsertId()
	rw.ID = id
	rw.CreatedAt = now
	return nil
}

func (s *SQLiteStore) UpdateDNSRewrite(ctx context.Context, rw *DNSRewrite) error {
	res, err := s.execWrite(ctx, `
		UPDATE dns_rewrites SET domain=?, answer=?, comment=?, enabled=? WHERE id=?`,
		strings.ToLower(strings.TrimSpace(rw.Domain)), strings.TrimSpace(rw.Answer), rw.Comment, boolToInt(rw.Enabled), rw.ID,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) DeleteDNSRewrite(ctx context.Context, id int64) error {
	res, err := s.execWrite(ctx, `DELETE FROM dns_rewrites WHERE id=?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- Client Policies ---

func (s *SQLiteStore) ListClientPolicies(ctx context.Context) ([]ClientPolicy, error) {
	groupMap, err := s.loadJunctionGroups(ctx, "client_groups", "client_id")
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, identifier, group_id, filtering_enabled, safe_search,
		       parental_categories_json, blocked_services_json, block_mode, aaaa_policy, custom_upstreams_json, created_at, updated_at
		FROM client_policies ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ClientPolicy
	for rows.Next() {
		var p ClientPolicy
		var filt, safe int
		var parentalJSON, servicesJSON, upstreamsJSON string
		if err := rows.Scan(&p.ID, &p.Name, &p.Identifier, &p.GroupID, &filt, &safe, &parentalJSON, &servicesJSON, &p.BlockMode, &p.AAAAPolicy, &upstreamsJSON, &p.CreatedAt, &p.UpdatedAt); err != nil {
			return nil, err
		}
		p.FilteringEnabled = filt != 0
		p.SafeSearch = safe != 0
		p.ParentalCategories = unmarshalStringSlice(parentalJSON)
		p.BlockedServices = unmarshalStringSlice(servicesJSON)
		p.CustomUpstreams = unmarshalStringSlice(upstreamsJSON)
		if gids := groupMap[p.ID]; len(gids) > 0 {
			p.GroupIDs = gids
			p.GroupID = gids[0]
		} else {
			p.GroupIDs = []int64{p.GroupID}
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) CreateClientPolicy(ctx context.Context, p *ClientPolicy) error {
	now := time.Now().UTC()
	p.GroupIDs = normalizeGroupIDs(p.GroupIDs, p.GroupID)
	p.GroupID = p.GroupIDs[0]

	var id int64
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
			INSERT INTO client_policies (name, identifier, group_id, filtering_enabled, safe_search,
			                             parental_categories_json, blocked_services_json, block_mode, aaaa_policy, custom_upstreams_json, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			p.Name, p.Identifier, p.GroupID, boolToInt(p.FilteringEnabled), boolToInt(p.SafeSearch),
			marshalStringSlice(p.ParentalCategories), marshalStringSlice(p.BlockedServices), p.BlockMode, p.AAAAPolicy, marshalStringSlice(p.CustomUpstreams), now, now,
		)
		if err != nil {
			if isUniqueErr(err) {
				return ErrConflict
			}
			return err
		}
		id, _ = res.LastInsertId()
		return s.setJunctionGroups(ctx, tx, "client_groups", "client_id", id, p.GroupIDs)
	})
	if err != nil {
		return err
	}
	p.ID = id
	p.CreatedAt = now
	p.UpdatedAt = now
	return nil
}

func (s *SQLiteStore) UpdateClientPolicy(ctx context.Context, p *ClientPolicy) error {
	now := time.Now().UTC()
	p.GroupIDs = normalizeGroupIDs(p.GroupIDs, p.GroupID)
	p.GroupID = p.GroupIDs[0]

	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
			UPDATE client_policies
			SET name=?, identifier=?, group_id=?, filtering_enabled=?, safe_search=?,
			    parental_categories_json=?, blocked_services_json=?, block_mode=?, aaaa_policy=?, custom_upstreams_json=?, updated_at=?
			WHERE id=?`,
			p.Name, p.Identifier, p.GroupID, boolToInt(p.FilteringEnabled), boolToInt(p.SafeSearch),
			marshalStringSlice(p.ParentalCategories), marshalStringSlice(p.BlockedServices), p.BlockMode, p.AAAAPolicy, marshalStringSlice(p.CustomUpstreams), now, p.ID,
		)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return ErrNotFound
		}
		return s.setJunctionGroups(ctx, tx, "client_groups", "client_id", p.ID, p.GroupIDs)
	})
	if err != nil {
		return err
	}
	p.UpdatedAt = now
	return nil
}

func (s *SQLiteStore) DeleteClientPolicy(ctx context.Context, id int64) error {
	res, err := s.execWrite(ctx, `DELETE FROM client_policies WHERE id=?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- Users ---

func (s *SQLiteStore) GetUserByUsername(ctx context.Context, username string) (*User, error) {
	var u User
	err := s.db.QueryRowContext(ctx, `
		SELECT id, username, password_hash, role, created_at FROM users WHERE username = ?`, username).
		Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (s *SQLiteStore) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, username, password_hash, role, created_at FROM users ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) CreateUser(ctx context.Context, u *User) error {
	now := time.Now().UTC()
	if u.Role == "" {
		u.Role = "admin"
	}
	res, err := s.execWrite(ctx, `INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)`,
		u.Username, u.PasswordHash, u.Role, now)
	if err != nil {
		if isUniqueErr(err) {
			return ErrConflict
		}
		return err
	}
	id, _ := res.LastInsertId()
	u.ID = id
	u.CreatedAt = now
	return nil
}

func (s *SQLiteStore) DeleteUser(ctx context.Context, id int64) error {
	res, err := s.execWrite(ctx, `DELETE FROM users WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- API Tokens ---

func (s *SQLiteStore) CreateAPIToken(ctx context.Context, t *APIToken) error {
	now := time.Now().UTC()
	if t.Role == "" {
		t.Role = "admin"
	}
	res, err := s.execWrite(ctx, `
		INSERT INTO api_tokens (name, token_hash, prefix, role, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		t.Name, t.TokenHash, t.Prefix, t.Role, t.ExpiresAt, now)
	if err != nil {
		return err
	}
	id, _ := res.LastInsertId()
	t.ID = id
	t.CreatedAt = now
	return nil
}

func (s *SQLiteStore) GetAPITokenByHash(ctx context.Context, hash string) (*APIToken, error) {
	var t APIToken
	var exp, last sql.NullTime
	err := s.db.QueryRowContext(ctx, `
		SELECT id, name, token_hash, prefix, role, expires_at, last_used_at, created_at
		FROM api_tokens WHERE token_hash = ?`, hash).
		Scan(&t.ID, &t.Name, &t.TokenHash, &t.Prefix, &t.Role, &exp, &last, &t.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if exp.Valid {
		v := exp.Time
		t.ExpiresAt = &v
	}
	if last.Valid {
		v := last.Time
		t.LastUsedAt = &v
	}
	return &t, nil
}

func (s *SQLiteStore) ListAPITokens(ctx context.Context) ([]APIToken, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, token_hash, prefix, role, expires_at, last_used_at, created_at
		FROM api_tokens ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []APIToken
	for rows.Next() {
		var t APIToken
		var exp, last sql.NullTime
		if err := rows.Scan(&t.ID, &t.Name, &t.TokenHash, &t.Prefix, &t.Role, &exp, &last, &t.CreatedAt); err != nil {
			return nil, err
		}
		if exp.Valid {
			v := exp.Time
			t.ExpiresAt = &v
		}
		if last.Valid {
			v := last.Time
			t.LastUsedAt = &v
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) TouchAPIToken(ctx context.Context, id int64, at time.Time) error {
	_, err := s.execWrite(ctx, `UPDATE api_tokens SET last_used_at = ? WHERE id = ?`, at.UTC(), id)
	return err
}

func (s *SQLiteStore) DeleteAPIToken(ctx context.Context, id int64) error {
	res, err := s.execWrite(ctx, `DELETE FROM api_tokens WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- Cluster Nodes ---

func (s *SQLiteStore) UpsertClusterNode(ctx context.Context, n *ClusterNode) error {
	_, err := s.execWrite(ctx, `
		INSERT INTO cluster_nodes (id, name, role, advertise_url, status, version, zone_count, rule_count, qps, last_seen)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name=excluded.name,
			role=excluded.role,
			advertise_url=excluded.advertise_url,
			status=excluded.status,
			version=excluded.version,
			zone_count=excluded.zone_count,
			rule_count=excluded.rule_count,
			qps=excluded.qps,
			last_seen=excluded.last_seen`,
		n.ID, n.Name, n.Role, n.AdvertiseURL, n.Status, n.Version, n.ZoneCount, n.RuleCount, n.QPS, n.LastSeen.UTC(),
	)
	return err
}

func (s *SQLiteStore) ListClusterNodes(ctx context.Context) ([]ClusterNode, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, role, advertise_url, status, version, zone_count, rule_count, qps, last_seen
		FROM cluster_nodes ORDER BY role ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ClusterNode
	for rows.Next() {
		var n ClusterNode
		if err := rows.Scan(&n.ID, &n.Name, &n.Role, &n.AdvertiseURL, &n.Status, &n.Version, &n.ZoneCount, &n.RuleCount, &n.QPS, &n.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// --- Time-Series Buckets ---

func (s *SQLiteStore) InsertTimeSeriesBucket(ctx context.Context, b TimeSeriesBucket) error {
	_, err := s.execWrite(ctx, `
		INSERT INTO timeseries_buckets (timestamp, total_queries, blocked, cached, forwarded, authoritative, avg_latency_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(timestamp) DO UPDATE SET
			total_queries=excluded.total_queries,
			blocked=excluded.blocked,
			cached=excluded.cached,
			forwarded=excluded.forwarded,
			authoritative=excluded.authoritative,
			avg_latency_ms=excluded.avg_latency_ms`,
		b.Timestamp.UTC(), b.TotalQueries, b.Blocked, b.Cached, b.Forwarded, b.Authoritative, b.AvgLatencyMs,
	)
	return err
}

func (s *SQLiteStore) QueryTimeSeries(ctx context.Context, since time.Time) ([]TimeSeriesBucket, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT timestamp, total_queries, blocked, cached, forwarded, authoritative, avg_latency_ms
		FROM timeseries_buckets WHERE timestamp >= ? ORDER BY timestamp ASC`, since.UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TimeSeriesBucket
	for rows.Next() {
		var b TimeSeriesBucket
		if err := rows.Scan(&b.Timestamp, &b.TotalQueries, &b.Blocked, &b.Cached, &b.Forwarded, &b.Authoritative, &b.AvgLatencyMs); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) UpsertTimeSeriesRollup(ctx context.Context, granularity string, b TimeSeriesBucket) error {
	_, err := s.execWrite(ctx, `
		INSERT INTO timeseries_rollups (granularity, timestamp, total_queries, blocked, cached, forwarded, authoritative, avg_latency_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(granularity, timestamp) DO UPDATE SET
			total_queries = timeseries_rollups.total_queries + excluded.total_queries,
			blocked = timeseries_rollups.blocked + excluded.blocked,
			cached = timeseries_rollups.cached + excluded.cached,
			forwarded = timeseries_rollups.forwarded + excluded.forwarded,
			authoritative = timeseries_rollups.authoritative + excluded.authoritative,
			avg_latency_ms = CASE
				WHEN (timeseries_rollups.total_queries + excluded.total_queries) > 0 THEN
					((timeseries_rollups.avg_latency_ms * timeseries_rollups.total_queries) + (excluded.avg_latency_ms * excluded.total_queries))
					/ (timeseries_rollups.total_queries + excluded.total_queries)
				ELSE 0
			END`,
		granularity, b.Timestamp.UTC(), b.TotalQueries, b.Blocked, b.Cached, b.Forwarded, b.Authoritative, b.AvgLatencyMs,
	)
	return err
}

func (s *SQLiteStore) QueryTimeSeriesRollup(ctx context.Context, granularity string, since time.Time) ([]TimeSeriesBucket, error) {
	if granularity == "" || granularity == "1m" {
		return s.QueryTimeSeries(ctx, since)
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT timestamp, total_queries, blocked, cached, forwarded, authoritative, avg_latency_ms
		FROM timeseries_rollups
		WHERE granularity = ? AND timestamp >= ?
		ORDER BY timestamp ASC`, granularity, since.UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TimeSeriesBucket
	for rows.Next() {
		var b TimeSeriesBucket
		if err := rows.Scan(&b.Timestamp, &b.TotalQueries, &b.Blocked, &b.Cached, &b.Forwarded, &b.Authoritative, &b.AvgLatencyMs); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) PruneTimeSeries(ctx context.Context, before time.Time) error {
	if _, err := s.execWrite(ctx, `DELETE FROM timeseries_buckets WHERE timestamp < ?`, before.UTC()); err != nil {
		return err
	}
	_, err := s.execWrite(ctx, `DELETE FROM timeseries_rollups WHERE timestamp < ?`, before.UTC())
	return err
}

// --- Settings ---

func (s *SQLiteStore) GetSetting(ctx context.Context, key string) (string, error) {
	var val string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return val, err
}

func (s *SQLiteStore) SetSetting(ctx context.Context, key, value string) error {
	_, err := s.execWrite(ctx, `
		INSERT INTO settings (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

func defaultSerial(now time.Time) uint32 {
	// YYYYMMDD01 format (RFC 1912)
	y, m, d := now.UTC().Date()
	return uint32(y*1000000 + int(m)*10000 + d*100 + 1)
}

// --- TSIG Keys ---

func (s *SQLiteStore) ListTSIGKeys(ctx context.Context) ([]TSIGKey, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, algorithm, secret, created_at
		FROM tsig_keys ORDER BY name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var keys []TSIGKey
	for rows.Next() {
		var k TSIGKey
		if err := rows.Scan(&k.ID, &k.Name, &k.Algorithm, &k.Secret, &k.CreatedAt); err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	return keys, rows.Err()
}

func (s *SQLiteStore) GetTSIGKey(ctx context.Context, id int64) (*TSIGKey, error) {
	var k TSIGKey
	err := s.db.QueryRowContext(ctx, `
		SELECT id, name, algorithm, secret, created_at
		FROM tsig_keys WHERE id = ?`, id).Scan(&k.ID, &k.Name, &k.Algorithm, &k.Secret, &k.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &k, nil
}

func (s *SQLiteStore) GetTSIGKeyByName(ctx context.Context, name string) (*TSIGKey, error) {
	var k TSIGKey
	err := s.db.QueryRowContext(ctx, `
		SELECT id, name, algorithm, secret, created_at
		FROM tsig_keys WHERE name = ?`, name).Scan(&k.ID, &k.Name, &k.Algorithm, &k.Secret, &k.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &k, nil
}

func (s *SQLiteStore) CreateTSIGKey(ctx context.Context, k *TSIGKey) error {
	now := time.Now().UTC()
	if k.Algorithm == "" {
		k.Algorithm = "hmac-sha256."
	}
	res, err := s.execWrite(ctx, `
		INSERT INTO tsig_keys (name, algorithm, secret, created_at)
		VALUES (?, ?, ?, ?)`,
		k.Name, k.Algorithm, k.Secret, now,
	)
	if err != nil {
		if isUniqueErr(err) {
			return ErrConflict
		}
		return err
	}
	id, _ := res.LastInsertId()
	k.ID = id
	k.CreatedAt = now
	return nil
}

func (s *SQLiteStore) DeleteTSIGKey(ctx context.Context, id int64) error {
	res, err := s.execWrite(ctx, `DELETE FROM tsig_keys WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
