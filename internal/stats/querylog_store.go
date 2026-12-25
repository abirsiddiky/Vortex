package stats

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"
)

const (
	qlWriteChanCap      = 32768
	qlBatchMaxRows      = 500
	qlBatchFlushEvery   = 500 * time.Millisecond
	qlDefaultPruneChunk = 50000
	qlDictCacheCap      = 50000
)

type qlClientKey struct {
	client   string
	clientID string
}

// QueryLogStore persists DNS query history in a dedicated WAL-mode SQLite database
// (separate from vortex.db so cluster snapshots stay small) using dictionary-interned
// lookup tables (ql_domains, ql_clients, ql_upstreams), async 500ms/500-row batched
// transactions, indexed keyset cursor pagination, and chunked retention pruning.
type QueryLogStore struct {
	db      *sql.DB
	writeDB *sql.DB
	writeMu sync.Mutex
	dsn     string

	// Single writer goroutine & non-blocking ingress queue.
	writeCh    chan QueryEvent
	flushCh    chan chan struct{}
	stopCh     chan struct{}
	closed     chan struct{}
	closedFlag atomic.Bool
	closeOnce  sync.Once

	writtenRows   atomic.Uint64
	droppedWrites atomic.Uint64

	// In-memory interning caches owned exclusively by writerLoop.
	domainIDs   map[string]int64
	clientIDs   map[qlClientKey]int64
	upstreamIDs map[string]int64
}

// OpenQueryLogStore opens (or initializes) a dedicated WAL-mode SQLite querylog database.
// Pass ":memory:" for ephemeral in-memory testing.
func OpenQueryLogStore(dsn string) (*QueryLogStore, error) {
	inMem := dsn == ":memory:" || strings.Contains(dsn, ":memory:") || strings.Contains(dsn, "mode=memory")
	if !inMem && !strings.HasPrefix(dsn, "file:") {
		if dir := filepath.Dir(dsn); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o750); err != nil {
				return nil, fmt.Errorf("create querylog dir: %w", err)
			}
		}
	}

	openDSN := dsn
	if !inMem {
		const params = "_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=wal_autocheckpoint(1000)&_pragma=journal_size_limit(16777216)&_pragma=temp_store(MEMORY)&_pragma=cache_size(-16000)"
		if strings.ContainsRune(openDSN, '?') {
			openDSN += "&" + params
		} else {
			openDSN += "?" + params
		}
	}

	writeDB, err := sql.Open("sqlite", openDSN)
	if err != nil {
		return nil, fmt.Errorf("open querylog sqlite writer: %w", err)
	}
	writeDB.SetMaxOpenConns(1)
	writeDB.SetMaxIdleConns(1)

	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=NORMAL;",
		"PRAGMA wal_autocheckpoint=1000;",
		"PRAGMA journal_size_limit=16777216;",
		"PRAGMA busy_timeout=10000;",
		"PRAGMA temp_store=MEMORY;",
		"PRAGMA cache_size=-16000;",
	}
	for _, p := range pragmas {
		if _, err := writeDB.Exec(p); err != nil {
			_ = writeDB.Close()
			return nil, fmt.Errorf("querylog pragma %q: %w", p, err)
		}
	}

	readDB := writeDB
	if !inMem {
		readDB, err = sql.Open("sqlite", openDSN)
		if err != nil {
			_ = writeDB.Close()
			return nil, fmt.Errorf("open querylog sqlite reader: %w", err)
		}
		readDB.SetMaxOpenConns(4)
		readDB.SetMaxIdleConns(2)
	}

	ql := &QueryLogStore{
		db:          readDB,
		writeDB:     writeDB,
		dsn:         dsn,
		writeCh:     make(chan QueryEvent, qlWriteChanCap),
		flushCh:     make(chan chan struct{}, 16),
		stopCh:      make(chan struct{}),
		closed:      make(chan struct{}),
		domainIDs:   make(map[string]int64, 4096),
		clientIDs:   make(map[qlClientKey]int64, 512),
		upstreamIDs: make(map[string]int64, 64),
	}
	if err := ql.migrate(); err != nil {
		_ = ql.Close()
		return nil, err
	}
	go ql.writerLoop()
	return ql, nil
}

func (ql *QueryLogStore) migrate() error {
	schema := `
CREATE TABLE IF NOT EXISTS ql_domains (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	domain TEXT NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS ql_clients (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	client TEXT NOT NULL,
	client_id TEXT NOT NULL DEFAULT '',
	UNIQUE(client, client_id)
);

CREATE TABLE IF NOT EXISTS ql_upstreams (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	upstream TEXT NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS query_log (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	ts_ms INTEGER NOT NULL,
	domain_id INTEGER NOT NULL,
	client_ref_id INTEGER NOT NULL,
	upstream_id INTEGER NOT NULL,
	qtype TEXT NOT NULL,
	protocol TEXT NOT NULL,
	status TEXT NOT NULL,
	rcode TEXT NOT NULL,
	latency_us INTEGER NOT NULL,
	reason TEXT NOT NULL DEFAULT '',
	rule_source TEXT NOT NULL DEFAULT '',
	rule_id INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_ql_ts_id ON query_log(ts_ms DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_ql_client_ts ON query_log(client_ref_id, ts_ms DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_ql_domain_ts ON query_log(domain_id, ts_ms DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_ql_status_ts ON query_log(status, ts_ms DESC, id DESC);
`
	_, err := ql.writeDB.Exec(schema)
	return err
}

// Enqueue schedules a QueryEvent for asynchronous batched persistence without blocking.
func (ql *QueryLogStore) Enqueue(ev QueryEvent) {
	if ql == nil || ql.closedFlag.Load() {
		return
	}
	select {
	case ql.writeCh <- ev:
	default:
		ql.droppedWrites.Add(1)
	}
}

// Flush blocks until all events enqueued prior to this call have been committed to SQLite.
func (ql *QueryLogStore) Flush() {
	if ql == nil || ql.closedFlag.Load() {
		return
	}
	done := make(chan struct{})
	select {
	case ql.flushCh <- done:
		select {
		case <-done:
		case <-ql.closed:
		}
	case <-ql.closed:
	}
}

// Close flushes all pending batched events and closes the underlying SQLite database.
func (ql *QueryLogStore) Close() error {
	if ql == nil {
		return nil
	}
	var closeErr error
	ql.closeOnce.Do(func() {
		ql.closedFlag.Store(true)
		close(ql.stopCh)
		<-ql.closed
		if ql.writeDB != nil && ql.writeDB != ql.db {
			closeErr = ql.writeDB.Close()
		}
		if err := ql.db.Close(); err != nil && closeErr == nil {
			closeErr = err
		}
	})
	return closeErr
}

// MaxID returns the highest persisted query_log.id (0 if empty).
func (ql *QueryLogStore) MaxID(ctx context.Context) uint64 {
	if ql == nil {
		return 0
	}
	var maxID uint64
	_ = ql.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(id), 0) FROM query_log`).Scan(&maxID)
	return maxID
}

// WrittenRows returns the cumulative number of query events committed to querylog.db.
func (ql *QueryLogStore) WrittenRows() uint64 {
	if ql == nil {
		return 0
	}
	return ql.writtenRows.Load()
}

// DroppedWrites returns the cumulative number of events dropped due to write queue saturation.
func (ql *QueryLogStore) DroppedWrites() uint64 {
	if ql == nil {
		return 0
	}
	return ql.droppedWrites.Load()
}

func (ql *QueryLogStore) writerLoop() {
	defer close(ql.closed)

	batch := make([]QueryEvent, 0, qlBatchMaxRows)
	ticker := time.NewTicker(qlBatchFlushEvery)
	defer ticker.Stop()

	commit := func() {
		if len(batch) == 0 {
			return
		}
		if err := ql.commitBatch(batch); err == nil {
			ql.writtenRows.Add(uint64(len(batch)))
		}
		batch = batch[:0]
	}

	drainAll := func() {
		for {
			select {
			case ev := <-ql.writeCh:
				batch = append(batch, ev)
				if len(batch) >= qlBatchMaxRows {
					commit()
				}
			default:
				commit()
				return
			}
		}
	}

	for {
		select {
		case ev := <-ql.writeCh:
			batch = append(batch, ev)
			if len(batch) >= qlBatchMaxRows {
				commit()
			}
		case <-ticker.C:
			commit()
		case done := <-ql.flushCh:
			drainAll()
			close(done)
		case <-ql.stopCh:
			drainAll()
			return
		}
	}
}

func (ql *QueryLogStore) commitBatch(events []QueryEvent) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	ql.writeMu.Lock()
	defer ql.writeMu.Unlock()

	tx, err := ql.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	insDomain, err := tx.PrepareContext(ctx, `INSERT OR IGNORE INTO ql_domains (domain) VALUES (?)`)
	if err != nil {
		return err
	}
	defer insDomain.Close()
	selDomain, err := tx.PrepareContext(ctx, `SELECT id FROM ql_domains WHERE domain = ?`)
	if err != nil {
		return err
	}
	defer selDomain.Close()

	insClient, err := tx.PrepareContext(ctx, `INSERT OR IGNORE INTO ql_clients (client, client_id) VALUES (?, ?)`)
	if err != nil {
		return err
	}
	defer insClient.Close()
	selClient, err := tx.PrepareContext(ctx, `SELECT id FROM ql_clients WHERE client = ? AND client_id = ?`)
	if err != nil {
		return err
	}
	defer selClient.Close()

	insUpstream, err := tx.PrepareContext(ctx, `INSERT OR IGNORE INTO ql_upstreams (upstream) VALUES (?)`)
	if err != nil {
		return err
	}
	defer insUpstream.Close()
	selUpstream, err := tx.PrepareContext(ctx, `SELECT id FROM ql_upstreams WHERE upstream = ?`)
	if err != nil {
		return err
	}
	defer selUpstream.Close()

	insLog, err := tx.PrepareContext(ctx, `
		INSERT INTO query_log (
			ts_ms, domain_id, client_ref_id, upstream_id,
			qtype, protocol, status, rcode, latency_us,
			reason, rule_source, rule_id
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer insLog.Close()

	// Bound interning maps to avoid unbounded RAM under random subdomain floods.
	if len(ql.domainIDs) > qlDictCacheCap {
		clear(ql.domainIDs)
	}
	if len(ql.clientIDs) > qlDictCacheCap {
		clear(ql.clientIDs)
	}
	if len(ql.upstreamIDs) > 4096 {
		clear(ql.upstreamIDs)
	}

	for i := range events {
		ev := &events[i]
		domID, err := ql.internDomain(ctx, insDomain, selDomain, ev.Domain)
		if err != nil {
			return err
		}
		cliID, err := ql.internClient(ctx, insClient, selClient, ev.Client, ev.ClientID)
		if err != nil {
			return err
		}
		upsID, err := ql.internUpstream(ctx, insUpstream, selUpstream, ev.Upstream)
		if err != nil {
			return err
		}
		tsMs := ev.Timestamp.UTC().UnixMilli()
		latUs := int64(ev.LatencyMs * 1000.0)
		if _, err := insLog.ExecContext(ctx,
			tsMs, domID, cliID, upsID,
			ev.Type, ev.Protocol, string(ev.Status), ev.Rcode, latUs,
			ev.Reason, ev.RuleSource, ev.RuleID,
		); err != nil {
			return err
		}
	}

	return tx.Commit()
}

func (ql *QueryLogStore) internDomain(ctx context.Context, ins, sel *sql.Stmt, domain string) (int64, error) {
	if id, ok := ql.domainIDs[domain]; ok {
		return id, nil
	}
	if _, err := ins.ExecContext(ctx, domain); err != nil {
		return 0, err
	}
	var id int64
	if err := sel.QueryRowContext(ctx, domain).Scan(&id); err != nil {
		return 0, err
	}
	ql.domainIDs[domain] = id
	return id, nil
}

func (ql *QueryLogStore) internClient(ctx context.Context, ins, sel *sql.Stmt, client, clientID string) (int64, error) {
	key := qlClientKey{client: client, clientID: clientID}
	if id, ok := ql.clientIDs[key]; ok {
		return id, nil
	}
	if _, err := ins.ExecContext(ctx, client, clientID); err != nil {
		return 0, err
	}
	var id int64
	if err := sel.QueryRowContext(ctx, client, clientID).Scan(&id); err != nil {
		return 0, err
	}
	ql.clientIDs[key] = id
	return id, nil
}

func (ql *QueryLogStore) internUpstream(ctx context.Context, ins, sel *sql.Stmt, upstream string) (int64, error) {
	if id, ok := ql.upstreamIDs[upstream]; ok {
		return id, nil
	}
	if _, err := ins.ExecContext(ctx, upstream); err != nil {
		return 0, err
	}
	var id int64
	if err := sel.QueryRowContext(ctx, upstream).Scan(&id); err != nil {
		return 0, err
	}
	ql.upstreamIDs[upstream] = id
	return id, nil
}

// Query searches persisted query logs newest-first using indexed filters and keyset
// cursor pagination (BeforeID, Since, Until) plus legacy Offset compatibility.
func (ql *QueryLogStore) Query(ctx context.Context, f QueryLogFilter) ([]QueryEvent, error) {
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 100
	}
	var conds []string
	var args []any

	if f.BeforeID > 0 {
		conds = append(conds, "q.id < ?")
		args = append(args, f.BeforeID)
	}
	if !f.Since.IsZero() {
		conds = append(conds, "q.ts_ms >= ?")
		args = append(args, f.Since.UTC().UnixMilli())
	}
	if !f.Until.IsZero() {
		conds = append(conds, "q.ts_ms <= ?")
		args = append(args, f.Until.UTC().UnixMilli())
	}
	if st := strings.ToLower(strings.TrimSpace(f.Status)); st != "" {
		conds = append(conds, "q.status = ?")
		args = append(args, st)
	}
	if qt := strings.ToUpper(strings.TrimSpace(f.Type)); qt != "" {
		conds = append(conds, "q.qtype = ?")
		args = append(args, qt)
	}
	if cli := strings.TrimSpace(f.Client); cli != "" {
		conds = append(conds, "(c.client = ? OR c.client_id = ?)")
		args = append(args, cli, cli)
	}
	if search := strings.ToLower(strings.TrimSpace(f.Search)); search != "" {
		pat := "%" + search + "%"
		conds = append(conds, "(LOWER(d.domain) LIKE ? OR LOWER(c.client) LIKE ? OR LOWER(c.client_id) LIKE ?)")
		args = append(args, pat, pat, pat)
	}

	var qb strings.Builder
	qb.WriteString(`
		SELECT q.id, q.ts_ms, d.domain, q.qtype, c.client, c.client_id,
		       q.protocol, q.status, q.rcode, q.latency_us, u.upstream,
		       q.reason, q.rule_source, q.rule_id
		FROM query_log q
		JOIN ql_domains d ON d.id = q.domain_id
		JOIN ql_clients c ON c.id = q.client_ref_id
		JOIN ql_upstreams u ON u.id = q.upstream_id`)
	if len(conds) > 0 {
		qb.WriteString(" WHERE ")
		qb.WriteString(strings.Join(conds, " AND "))
	}
	qb.WriteString(" ORDER BY q.ts_ms DESC, q.id DESC LIMIT ?")
	args = append(args, f.Limit)
	if f.Offset > 0 {
		qb.WriteString(" OFFSET ?")
		args = append(args, f.Offset)
	}

	rows, err := ql.db.QueryContext(ctx, qb.String(), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]QueryEvent, 0, f.Limit)
	for rows.Next() {
		var ev QueryEvent
		var tsMs, latUs int64
		var statusStr string
		if err := rows.Scan(
			&ev.ID, &tsMs, &ev.Domain, &ev.Type, &ev.Client, &ev.ClientID,
			&ev.Protocol, &statusStr, &ev.Rcode, &latUs, &ev.Upstream,
			&ev.Reason, &ev.RuleSource, &ev.RuleID,
		); err != nil {
			return nil, err
		}
		ev.Timestamp = time.UnixMilli(tsMs).UTC()
		ev.Status = QueryStatus(statusStr)
		ev.LatencyMs = float64(latUs) / 1000.0
		out = append(out, ev)
	}
	return out, rows.Err()
}

// PruneBeforeChunked deletes rows older than `before` in bounded chunks (default 50,000 rows
// per transaction) to avoid holding long SQLite write locks during retention cleanup.
// Returns (totalRowsDeleted, chunksExecuted, error).
func (ql *QueryLogStore) PruneBeforeChunked(ctx context.Context, before time.Time, chunkSize int) (int64, int, error) {
	if ql == nil {
		return 0, 0, nil
	}
	if chunkSize <= 0 {
		chunkSize = qlDefaultPruneChunk
	}
	cutoffMs := before.UTC().UnixMilli()
	var totalDeleted int64
	chunks := 0

	for {
		if ctx.Err() != nil {
			return totalDeleted, chunks, ctx.Err()
		}
		ql.writeMu.Lock()
		res, err := ql.writeDB.ExecContext(ctx, `
			DELETE FROM query_log
			WHERE id IN (
				SELECT id FROM query_log WHERE ts_ms < ? LIMIT ?
			)`, cutoffMs, chunkSize)
		ql.writeMu.Unlock()
		if err != nil {
			return totalDeleted, chunks, err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			break
		}
		totalDeleted += n
		chunks++
		if n < int64(chunkSize) {
			break
		}
		// Yield briefly between large chunks so concurrent writer batches proceed smoothly.
		select {
		case <-ctx.Done():
			return totalDeleted, chunks, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
	return totalDeleted, chunks, nil
}
