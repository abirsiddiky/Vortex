package stats

import (
	"context"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vortex-dns/vortex/internal/store"
)

// QueryStatus classifies how a query was handled.
type QueryStatus string

const (
	StatusAllowed       QueryStatus = "allowed"
	StatusBlocked       QueryStatus = "blocked"
	StatusCached        QueryStatus = "cached"
	StatusForwarded     QueryStatus = "forwarded"
	StatusAuthoritative QueryStatus = "authoritative"
	StatusError         QueryStatus = "error"
)

const (
	eventChannelCap       = 16384
	aggregatorBatchSize   = 64
	hourlyTopTruncateMax  = 100
	highWaterDomainsCap   = 10000
	highWaterBlockedCap   = 5000
	highWaterClientsCap   = 5000
)

// QueryEvent captures a single DNS transaction for the realtime log and WebSocket feed.
type QueryEvent struct {
	ID         uint64      `json:"id"`
	Timestamp  time.Time   `json:"timestamp"`
	Domain     string      `json:"domain"`
	Type       string      `json:"type"`
	Client     string      `json:"client"`
	ClientID   string      `json:"client_id,omitempty"`
	Protocol   string      `json:"protocol"`
	Status     QueryStatus `json:"status"`
	Rcode      string      `json:"rcode"`
	LatencyMs  float64     `json:"latency_ms"`
	Upstream   string      `json:"upstream,omitempty"`
	Reason     string      `json:"reason,omitempty"`
	RuleSource string      `json:"rule_source,omitempty"`
	RuleID     int64       `json:"rule_id,omitempty"`
}

// TopItem represents an entry in top domains / top blocked / top clients / top upstreams / breakdowns.
type TopItem struct {
	Key   string `json:"key"`
	Count uint64 `json:"count"`
}

// QPSPoint is one second in the live QPS sparkline.
type QPSPoint struct {
	Timestamp int64  `json:"timestamp"`
	Queries   uint64 `json:"queries"`
	Blocked   uint64 `json:"blocked"`
}

// SystemInfo exposes runtime resource usage for the dashboard.
type SystemInfo struct {
	UptimeSeconds int64   `json:"uptime_seconds"`
	NumCPU        int     `json:"num_cpu"`
	Goroutines    int     `json:"goroutines"`
	AllocMB       float64 `json:"alloc_mb"`
	SysMB         float64 `json:"sys_mb"`
	GoVersion     string  `json:"go_version"`
}

// FailureCounters exposes breakdown counts of failed/errored DNS responses for dashboard visibility.
type FailureCounters struct {
	ServFail        uint64 `json:"servfail"`
	Refused         uint64 `json:"refused"`
	UpstreamTimeout uint64 `json:"upstream_timeout"`
	UpstreamFailed  uint64 `json:"upstream_failed"`
	Total           uint64 `json:"total"`
}

// Summary is the live dashboard overview payload.
type Summary struct {
	TotalQueries  uint64          `json:"total_queries"`
	Blocked       uint64          `json:"blocked"`
	Cached        uint64          `json:"cached"`
	Forwarded     uint64          `json:"forwarded"`
	Authoritative uint64          `json:"authoritative"`
	Errors        uint64          `json:"errors"`
	Failures      FailureCounters `json:"failures"`
	BlockedPct    float64         `json:"blocked_pct"`
	CacheHitPct   float64    `json:"cache_hit_pct"`
	AvgLatencyMs  float64    `json:"avg_latency_ms"`
	CurrentQPS    float64    `json:"current_qps"`
	LiveQPS       []QPSPoint `json:"live_qps"`
	TopDomains    []TopItem  `json:"top_domains"`
	TopBlocked    []TopItem  `json:"top_blocked"`
	TopClients    []TopItem  `json:"top_clients"`
	TopUpstreams  []TopItem  `json:"top_upstreams"`
	QueryTypes    []TopItem  `json:"query_types"`
	Protocols     []TopItem  `json:"protocols"`
	Rcodes        []TopItem  `json:"rcodes"`
	DroppedEvents uint64     `json:"dropped_events,omitempty"`
	System        SystemInfo `json:"system"`
}

// QueryLogFilter filters entries returned from the persistent querylog.db or in-memory ring buffer.
type QueryLogFilter struct {
	Search   string
	Status   string
	Client   string
	Type     string
	BeforeID uint64
	Since    time.Time
	Until    time.Time
	Limit    int
	Offset   int
}

type secBucket struct {
	sec     atomic.Int64
	queries atomic.Uint64
	blocked atomic.Uint64
}

type truncateReq struct {
	maxEntries int
	done       chan struct{}
}

// Collector aggregates lock-free DNS counters, live QPS windows, top-N charts,
// qtype/protocol/rcode distributions, a ring-buffer query log, multi-granularity
// persistent time-series rollups (1m/1h/1d), and realtime subscribers via a
// dedicated background aggregator goroutine decoupled from the DNS hot path.
type Collector struct {
	startedAt time.Time
	store     store.ConfigStore
	retention int

	nextID        atomic.Uint64
	totalQueries  atomic.Uint64
	blocked       atomic.Uint64
	cached        atomic.Uint64
	forwarded     atomic.Uint64
	authoritative atomic.Uint64
	errors          atomic.Uint64
	failServFail    atomic.Uint64
	failRefused     atomic.Uint64
	failUpTimeout   atomic.Uint64
	failUpFailed    atomic.Uint64
	latencyMicros   atomic.Uint64
	droppedEvents atomic.Uint64

	// Interval snapshot deltas for periodic time-series persistence
	lastPersistedTotal atomic.Uint64
	lastPersistedBlock atomic.Uint64
	lastPersistedCache atomic.Uint64
	lastPersistedFwd   atomic.Uint64
	lastPersistedAuth  atomic.Uint64
	lastPersistedLatUs atomic.Uint64

	// 60-second circular live QPS ring (lock-free)
	qpsRing [60]secBucket

	// Decoupled channel pipeline: DNS workers send non-blockingly here; single consumer owns mutations.
	eventCh    chan QueryEvent
	syncCh     chan chan struct{}
	truncateCh chan truncateReq
	stopCh     chan struct{}
	closed     chan struct{}
	closedFlag atomic.Bool
	closeOnce  sync.Once

	// Fixed-capacity ring buffer for query log (written only by aggregator, read by API)
	logMu   sync.RWMutex
	logBuf  []QueryEvent
	logHead int
	logFull bool

	// Top-N & breakdown counters (written only by aggregator, read by Summary)
	topMu          sync.RWMutex
	topDomains     map[string]uint64
	topBlocked     map[string]uint64
	topClients     map[string]uint64
	topUpstreams   map[string]uint64
	qtypeCounts    map[string]uint64
	protocolCounts map[string]uint64
	rcodeCounts    map[string]uint64

	// Realtime subscribers (WebSocket hub / SSE clients)
	subMu       sync.RWMutex
	subscribers map[chan QueryEvent]struct{}

	// Optional dedicated WAL-mode querylog.db store (P12)
	qlMu            sync.RWMutex
	qlStore         *QueryLogStore
	qlRetentionDays int

	metrics *Metrics
}

// MaxRetentionDays is the hard maximum retention window for saved queries and time-series data.
// Queries and rollups older than 30 days are automatically pruned.
const MaxRetentionDays = 30

// New creates a Collector with ring buffer size and optional persistent store,
// starting its dedicated background aggregator goroutine immediately.
func New(ringSize, retentionDays int, st store.ConfigStore, promEnabled bool) *Collector {
	if ringSize <= 0 {
		ringSize = 10000
	}
	if retentionDays <= 0 || retentionDays > MaxRetentionDays {
		retentionDays = MaxRetentionDays
	}
	c := &Collector{
		// Keep monotonic clock reading (do NOT call .UTC(), which strips monotonic time
		// in Go and causes wall-clock/NTP jumps to corrupt uptime calculations).
		startedAt:      time.Now(),
		store:          st,
		retention:      retentionDays,
		eventCh:        make(chan QueryEvent, eventChannelCap),
		syncCh:         make(chan chan struct{}, 16),
		truncateCh:     make(chan truncateReq, 4),
		stopCh:         make(chan struct{}),
		closed:         make(chan struct{}),
		logBuf:         make([]QueryEvent, ringSize),
		topDomains:     make(map[string]uint64, 1024),
		topBlocked:     make(map[string]uint64, 512),
		topClients:     make(map[string]uint64, 256),
		topUpstreams:   make(map[string]uint64, 32),
		qtypeCounts:    make(map[string]uint64, 32),
		protocolCounts: make(map[string]uint64, 8),
		rcodeCounts:    make(map[string]uint64, 16),
		subscribers:    make(map[chan QueryEvent]struct{}),
	}
	if promEnabled {
		c.metrics = NewMetrics()
	}
	go c.runAggregator()
	return c
}

// SetQueryLogStore attaches a dedicated WAL-mode QueryLogStore for persistent
// batched query logging, cursor pagination, and chunked retention pruning.
func (c *Collector) SetQueryLogStore(ql *QueryLogStore, retentionDays int) {
	if retentionDays <= 0 {
		retentionDays = c.retention
	}
	if retentionDays > MaxRetentionDays {
		retentionDays = MaxRetentionDays
	}
	c.qlMu.Lock()
	c.qlStore = ql
	c.qlRetentionDays = retentionDays
	c.qlMu.Unlock()
	if ql != nil {
		if maxID := ql.MaxID(context.Background()); maxID > 0 {
			for {
				cur := c.nextID.Load()
				if cur >= maxID {
					break
				}
				if c.nextID.CompareAndSwap(cur, maxID) {
					break
				}
			}
		}
	}
}

// Close gracefully drains any queued query events, stops the background aggregator,
// and closes any attached persistent QueryLogStore. Safe to call multiple times.
func (c *Collector) Close() {
	c.closeOnce.Do(func() {
		c.closedFlag.Store(true)
		close(c.stopCh)
		<-c.closed
		c.qlMu.RLock()
		ql := c.qlStore
		c.qlMu.RUnlock()
		if ql != nil {
			_ = ql.Close()
		}
	})
}

// Flush blocks until all events enqueued prior to this call have been processed by the aggregator.
func (c *Collector) Flush() {
	c.syncAggregator()
}

func (c *Collector) syncAggregator() {
	if c.closedFlag.Load() {
		return
	}
	done := make(chan struct{})
	select {
	case c.syncCh <- done:
		select {
		case <-done:
		case <-c.closed:
		}
	case <-c.closed:
	}
}

// TruncateTopMaps trims the unbounded-cardinality top-N maps (domains, blocked, clients)
// down to at most maxEntries heavy hitters so long-running memory remains tightly bounded.
func (c *Collector) TruncateTopMaps(maxEntries int) {
	if maxEntries <= 0 {
		maxEntries = hourlyTopTruncateMax
	}
	if c.closedFlag.Load() {
		return
	}
	done := make(chan struct{})
	select {
	case c.truncateCh <- truncateReq{maxEntries: maxEntries, done: done}:
		select {
		case <-done:
		case <-c.closed:
		}
	case <-c.closed:
	}
}

// Metrics returns the optional Prometheus metrics container.
func (c *Collector) Metrics() *Metrics {
	return c.metrics
}

// Record logs a completed DNS query with zero mutex locks on the calling DNS worker goroutine.
// Exact atomic counters and the 60-second QPS ring update lock-free inline; ring-buffer storage,
// top-N / breakdown maps, Prometheus observations, and WebSocket fan-out run asynchronously on
// the dedicated aggregator goroutine.
func (c *Collector) Record(ev QueryEvent) {
	ev.ID = c.nextID.Add(1)
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}

	c.totalQueries.Add(1)
	c.latencyMicros.Add(uint64(ev.LatencyMs * 1000))

	switch ev.Status {
	case StatusBlocked:
		c.blocked.Add(1)
	case StatusCached:
		c.cached.Add(1)
	case StatusForwarded:
		c.forwarded.Add(1)
	case StatusAuthoritative:
		c.authoritative.Add(1)
	case StatusError:
		c.errors.Add(1)
	}

	// Track detailed failure categories lock-free for dashboard visibility.
	switch ev.Rcode {
	case "SERVFAIL":
		c.failServFail.Add(1)
	case "REFUSED":
		c.failRefused.Add(1)
	}
	if ev.Reason != "" {
		lr := strings.ToLower(ev.Reason)
		if strings.Contains(lr, "timeout") || strings.Contains(lr, "deadline exceeded") {
			c.failUpTimeout.Add(1)
		}
		if strings.Contains(lr, "all upstreams failed") || strings.Contains(lr, "all parallel upstreams failed") || strings.Contains(lr, "upstream_error") {
			c.failUpFailed.Add(1)
		}
	}

	// Update 1-second QPS ring bucket lock-free.
	sec := ev.Timestamp.Unix()
	slot := &c.qpsRing[sec%60]
	if cur := slot.sec.Load(); cur != sec {
		if slot.sec.CompareAndSwap(cur, sec) {
			slot.queries.Store(0)
			slot.blocked.Store(0)
		}
	}
	slot.queries.Add(1)
	if ev.Status == StatusBlocked {
		slot.blocked.Add(1)
	}

	if c.closedFlag.Load() {
		return
	}
	select {
	case c.eventCh <- ev:
	default:
		// Never block DNS workers under extreme overload; count the drop explicitly.
		c.droppedEvents.Add(1)
		if c.metrics != nil {
			c.metrics.StatsDroppedEvents.Inc()
		}
	}
}

func (c *Collector) runAggregator() {
	defer close(c.closed)
	var batch [aggregatorBatchSize]QueryEvent

	drainAll := func() {
		for {
			n := 0
			for n < aggregatorBatchSize {
				select {
				case ev := <-c.eventCh:
					batch[n] = ev
					n++
				default:
					goto applyDrain
				}
			}
		applyDrain:
			if n == 0 {
				return
			}
			c.applyBatch(batch[:n])
		}
	}

	for {
		select {
		case ev := <-c.eventCh:
			batch[0] = ev
			n := 1
			for n < aggregatorBatchSize {
				select {
				case next := <-c.eventCh:
					batch[n] = next
					n++
				default:
					goto applyBatchNow
				}
			}
		applyBatchNow:
			c.applyBatch(batch[:n])

		case done := <-c.syncCh:
			drainAll()
			close(done)

		case req := <-c.truncateCh:
			drainAll()
			c.applyTruncate(req.maxEntries)
			close(req.done)

		case <-c.stopCh:
			drainAll()
			return
		}
	}
}

func (c *Collector) applyBatch(events []QueryEvent) {
	// 1. Append entire batch to ring buffer with a single lock acquisition.
	c.logMu.Lock()
	bufLen := len(c.logBuf)
	for i := range events {
		c.logBuf[c.logHead] = events[i]
		c.logHead++
		if c.logHead >= bufLen {
			c.logHead = 0
			c.logFull = true
		}
	}
	c.logMu.Unlock()

	// 2. Update top-N and qtype/protocol/rcode breakdowns with a single lock acquisition.
	c.topMu.Lock()
	for i := range events {
		ev := &events[i]
		if ev.Domain != "" {
			c.topDomains[ev.Domain]++
			if ev.Status == StatusBlocked {
				c.topBlocked[ev.Domain]++
			}
		}
		if ev.Client != "" {
			c.topClients[ev.Client]++
		}
		if ev.Upstream != "" {
			c.topUpstreams[ev.Upstream]++
		}
		qtype := ev.Type
		if qtype == "" {
			qtype = "UNKNOWN"
		}
		c.qtypeCounts[qtype]++

		proto := ev.Protocol
		if proto == "" {
			proto = "unknown"
		}
		c.protocolCounts[proto]++

		rcode := ev.Rcode
		if rcode == "" {
			rcode = "UNKNOWN"
		}
		c.rcodeCounts[rcode]++
	}
	// High-water safety valve against random-subdomain / spoofed-IP floods between hourly prunes.
	if len(c.topDomains) > highWaterDomainsCap {
		c.topDomains = trimMapTopN(c.topDomains, hourlyTopTruncateMax)
	}
	if len(c.topBlocked) > highWaterBlockedCap {
		c.topBlocked = trimMapTopN(c.topBlocked, hourlyTopTruncateMax)
	}
	if len(c.topClients) > highWaterClientsCap {
		c.topClients = trimMapTopN(c.topClients, hourlyTopTruncateMax)
	}
	c.topMu.Unlock()

	// 3. Observe Prometheus metrics off the DNS hot path.
	if c.metrics != nil {
		for i := range events {
			ev := &events[i]
			c.metrics.ObserveQuery(string(ev.Status), ev.Type, ev.Protocol, ev.Rcode, ev.LatencyMs/1000.0)
		}
	}

	// 4. Non-blocking fan-out to WebSocket / SSE subscribers.
	c.subMu.RLock()
	if len(c.subscribers) > 0 {
		for i := range events {
			ev := events[i]
			for ch := range c.subscribers {
				select {
				case ch <- ev:
				default:
					// Slow subscriber: drop frame rather than stalling aggregator.
				}
			}
		}
	}
	c.subMu.RUnlock()

	// 5. Enqueue into dedicated WAL-mode querylog.db off the DNS hot path.
	c.qlMu.RLock()
	ql := c.qlStore
	c.qlMu.RUnlock()
	if ql != nil {
		for i := range events {
			ql.Enqueue(events[i])
		}
	}
}

func (c *Collector) applyTruncate(maxEntries int) {
	c.topMu.Lock()
	if len(c.topDomains) > maxEntries {
		c.topDomains = trimMapTopN(c.topDomains, maxEntries)
	}
	if len(c.topBlocked) > maxEntries {
		c.topBlocked = trimMapTopN(c.topBlocked, maxEntries)
	}
	if len(c.topClients) > maxEntries {
		c.topClients = trimMapTopN(c.topClients, maxEntries)
	}
	c.topMu.Unlock()
}

// Subscribe registers a channel to receive live QueryEvents.
func (c *Collector) Subscribe() (chan QueryEvent, func()) {
	ch := make(chan QueryEvent, 256)
	c.subMu.Lock()
	c.subscribers[ch] = struct{}{}
	c.subMu.Unlock()
	unsub := func() {
		c.subMu.Lock()
		delete(c.subscribers, ch)
		c.subMu.Unlock()
	}
	return ch, unsub
}

// CurrentQPS returns the average queries/sec over the last 5 completed seconds.
func (c *Collector) CurrentQPS() float64 {
	now := time.Now().Unix()
	var sum uint64
	for offset := int64(1); offset <= 5; offset++ {
		target := now - offset
		slot := &c.qpsRing[target%60]
		if slot.sec.Load() == target {
			sum += slot.queries.Load()
		}
	}
	return float64(sum) / 5.0
}

// Summary builds the live dashboard overview including live QPS, top charts,
// qtype/protocol/rcode breakdowns, and runtime stats.
func (c *Collector) Summary() Summary {
	c.syncAggregator()

	total := c.totalQueries.Load()
	blocked := c.blocked.Load()
	cached := c.cached.Load()
	forwarded := c.forwarded.Load()
	auth := c.authoritative.Load()
	errs := c.errors.Load()
	latUs := c.latencyMicros.Load()
	dropped := c.droppedEvents.Load()

	var blockedPct, cachePct, avgLat float64
	if total > 0 {
		blockedPct = float64(blocked) * 100.0 / float64(total)
		avgLat = float64(latUs) / float64(total) / 1000.0
	}
	if denom := cached + forwarded; denom > 0 {
		cachePct = float64(cached) * 100.0 / float64(denom)
	}

	now := time.Now().Unix()
	live := make([]QPSPoint, 0, 60)
	for i := int64(59); i >= 0; i-- {
		sec := now - i
		slot := &c.qpsRing[sec%60]
		pt := QPSPoint{Timestamp: sec}
		if slot.sec.Load() == sec {
			pt.Queries = slot.queries.Load()
			pt.Blocked = slot.blocked.Load()
		}
		live = append(live, pt)
	}

	c.topMu.RLock()
	topDom := topN(c.topDomains, 10)
	topBlk := topN(c.topBlocked, 10)
	topCli := topN(c.topClients, 10)
	topUps := topN(c.topUpstreams, 10)
	qtypes := topN(c.qtypeCounts, 20)
	protos := topN(c.protocolCounts, 16)
	rcodes := topN(c.rcodeCounts, 16)
	c.topMu.RUnlock()

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	return Summary{
		TotalQueries:  total,
		Blocked:       blocked,
		Cached:        cached,
		Forwarded:     forwarded,
		Authoritative: auth,
		Errors:        errs,
		Failures: FailureCounters{
			ServFail:        c.failServFail.Load(),
			Refused:         c.failRefused.Load(),
			UpstreamTimeout: c.failUpTimeout.Load(),
			UpstreamFailed:  c.failUpFailed.Load(),
			Total:           c.failServFail.Load() + c.failRefused.Load(),
		},
		BlockedPct:    blockedPct,
		CacheHitPct:   cachePct,
		AvgLatencyMs:  avgLat,
		CurrentQPS:    c.CurrentQPS(),
		LiveQPS:       live,
		TopDomains:    topDom,
		TopBlocked:    topBlk,
		TopClients:    topCli,
		TopUpstreams:  topUps,
		QueryTypes:    qtypes,
		Protocols:     protos,
		Rcodes:        rcodes,
		DroppedEvents: dropped,
		System: SystemInfo{
			UptimeSeconds: max(int64(time.Since(c.startedAt).Seconds()), 0),
			NumCPU:        runtime.NumCPU(),
			Goroutines:    runtime.NumGoroutine(),
			AllocMB:       float64(ms.Alloc) / (1024 * 1024),
			SysMB:         float64(ms.Sys) / (1024 * 1024),
			GoVersion:     runtime.Version(),
		},
	}
}

// QueryLog returns matching query events from newest to oldest.
func (c *Collector) QueryLog(f QueryLogFilter) []QueryEvent {
	return c.QueryLogContext(context.Background(), f)
}

// QueryLogContext returns matching query events from newest to oldest, querying the
// persistent WAL-mode querylog.db when attached (supporting indexed cursor pagination
// via BeforeID/Since/Until) or falling back to the in-memory ring buffer otherwise.
func (c *Collector) QueryLogContext(ctx context.Context, f QueryLogFilter) []QueryEvent {
	c.syncAggregator()

	c.qlMu.RLock()
	ql := c.qlStore
	c.qlMu.RUnlock()
	if ql != nil {
		ql.Flush()
		if entries, err := ql.Query(ctx, f); err == nil {
			return entries
		}
	}

	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 100
	}
	search := strings.ToLower(strings.TrimSpace(f.Search))
	status := strings.ToLower(strings.TrimSpace(f.Status))
	client := strings.TrimSpace(f.Client)
	qtype := strings.ToUpper(strings.TrimSpace(f.Type))

	c.logMu.RLock()
	defer c.logMu.RUnlock()

	n := c.logHead
	if c.logFull {
		n = len(c.logBuf)
	}
	if n == 0 {
		return []QueryEvent{}
	}

	out := make([]QueryEvent, 0, f.Limit)
	skipped := 0
	for i := 0; i < n; i++ {
		idx := c.logHead - 1 - i
		if idx < 0 {
			idx += len(c.logBuf)
		}
		ev := c.logBuf[idx]
		if f.BeforeID > 0 && ev.ID >= f.BeforeID {
			continue
		}
		if !f.Since.IsZero() && ev.Timestamp.Before(f.Since) {
			continue
		}
		if !f.Until.IsZero() && ev.Timestamp.After(f.Until) {
			continue
		}
		if status != "" && string(ev.Status) != status {
			continue
		}
		if client != "" && ev.Client != client && ev.ClientID != client {
			continue
		}
		if qtype != "" && ev.Type != qtype {
			continue
		}
		if search != "" && !strings.Contains(strings.ToLower(ev.Domain), search) && !strings.Contains(ev.Client, search) && !strings.Contains(strings.ToLower(ev.ClientID), search) {
			continue
		}
		if skipped < f.Offset {
			skipped++
			continue
		}
		out = append(out, ev)
		if len(out) >= f.Limit {
			break
		}
	}
	return out
}

// History returns persisted time-series buckets for "1h", "24h", "7d", or "30d"
// using automatic granularity selection (1m for <=24h, 1h for 7d, 1d for 30d).
func (c *Collector) History(ctx context.Context, window string) ([]store.TimeSeriesBucket, error) {
	return c.HistoryWithGranularity(ctx, window, "")
}

// HistoryWithGranularity returns persisted time-series buckets with optional explicit
// granularity ("1m", "1h", or "1d"). If granularity is empty, it is chosen automatically
// from window: "1h"/"24h" -> "1m", "7d" -> "1h", "30d" -> "1d". Windows beyond 30d
// are capped at 30 days.
func (c *Collector) HistoryWithGranularity(ctx context.Context, window, granularity string) ([]store.TimeSeriesBucket, error) {
	if c.store == nil {
		return []store.TimeSeriesBucket{}, nil
	}
	dur := 24 * time.Hour
	autoGran := "1m"
	switch strings.ToLower(strings.TrimSpace(window)) {
	case "1h":
		dur = time.Hour
		autoGran = "1m"
	case "7d":
		dur = 7 * 24 * time.Hour
		autoGran = "1h"
	case "30d":
		dur = MaxRetentionDays * 24 * time.Hour
		autoGran = "1d"
	}

	gran := strings.ToLower(strings.TrimSpace(granularity))
	switch gran {
	case "1m", "1h", "1d":
	default:
		gran = autoGran
	}

	since := time.Now().UTC().Add(-dur)
	if gran == "1m" {
		buckets, err := c.store.QueryTimeSeries(ctx, since)
		if err != nil {
			return nil, err
		}
		if buckets == nil {
			return []store.TimeSeriesBucket{}, nil
		}
		return buckets, nil
	}

	buckets, err := c.store.QueryTimeSeriesRollup(ctx, gran, since)
	if err != nil {
		return nil, err
	}
	if len(buckets) > 0 {
		return buckets, nil
	}
	// Backwards-compatibility fallback: aggregate legacy 1m buckets on the fly if rollups are empty.
	raw, err := c.store.QueryTimeSeries(ctx, since)
	if err != nil {
		return nil, err
	}
	return aggregateBuckets(raw, gran), nil
}

// PruneExpired immediately deletes persisted time-series buckets and querylog rows
// older than the configured retention window (capped at MaxRetentionDays = 30 days).
func (c *Collector) PruneExpired(ctx context.Context) {
	now := time.Now().UTC()
	if c.store != nil {
		ret := c.retention
		if ret <= 0 || ret > MaxRetentionDays {
			ret = MaxRetentionDays
		}
		_ = c.store.PruneTimeSeries(ctx, now.AddDate(0, 0, -ret))
	}
	c.qlMu.RLock()
	ql := c.qlStore
	qlRet := c.qlRetentionDays
	c.qlMu.RUnlock()
	if ql != nil {
		if qlRet <= 0 || qlRet > MaxRetentionDays {
			qlRet = MaxRetentionDays
		}
		_, _, _ = ql.PruneBeforeChunked(ctx, now.AddDate(0, 0, -qlRet), qlDefaultPruneChunk)
	}
}

// StartRollupLoop flushes 1m/1h/1d time-series metrics every minute, truncates top-N maps
// to top-100 every hour, and automatically prunes expired queries and buckets on startup and periodically.
func (c *Collector) StartRollupLoop(ctx context.Context) {
	go func() {
		// Prune any data older than retention immediately on startup so stale rows are cleaned even after restarts.
		c.PruneExpired(ctx)

		minTicker := time.NewTicker(1 * time.Minute)
		hourTicker := time.NewTicker(1 * time.Hour)
		defer minTicker.Stop()
		defer hourTicker.Stop()
		for {
			select {
			case <-ctx.Done():
				c.flushBucket(context.Background())
				return
			case <-minTicker.C:
				c.flushBucket(ctx)
				if c.store != nil {
					cutoff := time.Now().UTC().AddDate(0, 0, -c.retention)
					_ = c.store.PruneTimeSeries(ctx, cutoff)
				}
			case <-hourTicker.C:
				c.TruncateTopMaps(hourlyTopTruncateMax)
				c.PruneExpired(ctx)
			}
		}
	}()
}

// FlushBucket persists the accumulated delta since the last flush into 1m, 1h, and 1d rollups.
func (c *Collector) FlushBucket(ctx context.Context) {
	c.flushBucket(ctx)
}

func (c *Collector) flushBucket(ctx context.Context) {
	if c.store == nil {
		return
	}
	tot := c.totalQueries.Load()
	blk := c.blocked.Load()
	cac := c.cached.Load()
	fwd := c.forwarded.Load()
	aut := c.authoritative.Load()
	lat := c.latencyMicros.Load()

	dTot := tot - c.lastPersistedTotal.Swap(tot)
	dBlk := blk - c.lastPersistedBlock.Swap(blk)
	dCac := cac - c.lastPersistedCache.Swap(cac)
	dFwd := fwd - c.lastPersistedFwd.Swap(fwd)
	dAut := aut - c.lastPersistedAuth.Swap(aut)
	dLat := lat - c.lastPersistedLatUs.Swap(lat)

	if dTot == 0 {
		return
	}
	now := time.Now().UTC()
	avgMs := float64(dLat) / float64(dTot) / 1000.0
	delta := store.TimeSeriesBucket{
		Timestamp:     now.Truncate(time.Minute),
		TotalQueries:  dTot,
		Blocked:       dBlk,
		Cached:        dCac,
		Forwarded:     dFwd,
		Authoritative: dAut,
		AvgLatencyMs:  avgMs,
	}
	_ = c.store.InsertTimeSeriesBucket(ctx, delta)

	hourBucket := delta
	hourBucket.Timestamp = now.Truncate(time.Hour)
	_ = c.store.UpsertTimeSeriesRollup(ctx, "1h", hourBucket)

	dayBucket := delta
	dayBucket.Timestamp = now.Truncate(24 * time.Hour)
	_ = c.store.UpsertTimeSeriesRollup(ctx, "1d", dayBucket)
}

func aggregateBuckets(raw []store.TimeSeriesBucket, granularity string) []store.TimeSeriesBucket {
	if len(raw) == 0 {
		return []store.TimeSeriesBucket{}
	}
	step := time.Hour
	if granularity == "1d" {
		step = 24 * time.Hour
	}
	byTS := make(map[int64]store.TimeSeriesBucket, len(raw)/12+1)
	var keys []int64
	for _, b := range raw {
		ts := b.Timestamp.UTC().Truncate(step)
		k := ts.Unix()
		cur, exists := byTS[k]
		if !exists {
			b.Timestamp = ts
			byTS[k] = b
			keys = append(keys, k)
			continue
		}
		newTotal := cur.TotalQueries + b.TotalQueries
		if newTotal > 0 {
			cur.AvgLatencyMs = (cur.AvgLatencyMs*float64(cur.TotalQueries) + b.AvgLatencyMs*float64(b.TotalQueries)) / float64(newTotal)
		}
		cur.TotalQueries = newTotal
		cur.Blocked += b.Blocked
		cur.Cached += b.Cached
		cur.Forwarded += b.Forwarded
		cur.Authoritative += b.Authoritative
		byTS[k] = cur
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	out := make([]store.TimeSeriesBucket, 0, len(keys))
	for _, k := range keys {
		out = append(out, byTS[k])
	}
	return out
}

func trimMapTopN(m map[string]uint64, n int) map[string]uint64 {
	if len(m) <= n {
		return m
	}
	top := topN(m, n)
	trimmed := make(map[string]uint64, len(top)*2)
	for _, item := range top {
		trimmed[item.Key] = item.Count
	}
	return trimmed
}

func topN(m map[string]uint64, n int) []TopItem {
	items := make([]TopItem, 0, len(m))
	for k, v := range m {
		items = append(items, TopItem{Key: k, Count: v})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Count == items[j].Count {
			return items[i].Key < items[j].Key
		}
		return items[i].Count > items[j].Count
	})
	if len(items) > n {
		items = items[:n]
	}
	return items
}
