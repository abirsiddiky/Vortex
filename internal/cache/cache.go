package cache

import (
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

const (
	numShards          = 256
	shardMask          = numShards - 1
	staleTTL           = uint32(30)
	defaultFailureTTL  = uint32(30)
	maxFailureTTL      = uint32(300) // RFC 9520 §3.2 hard cap (5 minutes)
	entryFixed         = 192         // approximate struct + map overhead in bytes
)

// Options configures the sharded DNS cache.
type Options struct {
	MaxMemoryBytes            int64
	MinTTL                    uint32
	MaxTTL                    uint32
	NegativeTTL               uint32
	FailureTTL                uint32
	DisableFailureCache       bool
	PrefetchThreshold         float64
	PrefetchMinHits           uint64
	ServeStale                bool
	StaleMaxAge               uint32
	DisablePacketCache        bool
	PacketCacheMaxMemoryBytes int64
}

// LookupResult describes the outcome of a cache Get operation.
type LookupResult struct {
	Msg      *dns.Msg
	Hit      bool
	Stale    bool
	Prefetch bool
	Negative bool
	Failure  bool
	EDECode  uint16
	EDEText  string
}

// Stats captures cache operational counters.
type Stats struct {
	Hits        uint64      `json:"hits"`
	Misses      uint64      `json:"misses"`
	StaleHits   uint64      `json:"stale_hits"`
	FailureHits uint64      `json:"failure_hits"`
	Prefetches  uint64      `json:"prefetches"`
	Evictions   uint64      `json:"evictions"`
	Entries     int64       `json:"entries"`
	MemoryUsed  int64       `json:"memory_used_bytes"`
	HitRatio    float64     `json:"hit_ratio"`
	PacketCache PacketStats `json:"packet_cache"`
}

type cacheKey struct {
	qname  string // canonical lowercase FQDN
	qtype  uint16
	qclass uint16
	do     bool
	view   string
}

type entry struct {
	key         cacheKey
	hash        uint64
	msg         *dns.Msg
	wire        []byte // pre-packed wire representation for fast copying
	storedAt    int64  // unix seconds
	expiresAt   int64  // unix seconds
	origTTL     uint32
	negative    bool
	failure     bool
	edeCode     uint16
	edeText     string
	hasOwnCNAME bool
	sizeBytes   int64
	hits        atomic.Uint64
	prefetching atomic.Bool

	prev *entry
	next *entry
}

type shard struct {
	mu       sync.RWMutex
	items    map[cacheKey]*entry
	head     *entry // most recently used
	tail     *entry // least recently used
	memBytes int64
	maxBytes int64
}

// Cache is a 256-shard, TTL-aware, LRU DNS cache with negative caching,
// hot-entry prefetch signaling, RFC 8767 serve-stale support, and an integrated
// non-blocking wire PacketCache for zero-allocation hot-path replies.
type Cache struct {
	shards [numShards]shard
	opts   Options
	packet *PacketCache

	hits        atomic.Uint64
	misses      atomic.Uint64
	staleHits   atomic.Uint64
	failureHits atomic.Uint64
	prefetches  atomic.Uint64
	evictions   atomic.Uint64
	entries     atomic.Int64
	memUsed     atomic.Int64
}

// New creates a 256-shard Cache with the specified options.
func New(opts Options) *Cache {
	if opts.MaxMemoryBytes <= 0 {
		opts.MaxMemoryBytes = 128 * 1024 * 1024
	}
	if opts.MaxTTL == 0 {
		opts.MaxTTL = 86400
	}
	if opts.NegativeTTL == 0 {
		opts.NegativeTTL = 300
	}
	if !opts.DisableFailureCache && opts.FailureTTL == 0 {
		opts.FailureTTL = defaultFailureTTL
	}
	if opts.FailureTTL > maxFailureTTL {
		opts.FailureTTL = maxFailureTTL
	}
	if opts.StaleMaxAge == 0 {
		opts.StaleMaxAge = 86400
	}
	c := &Cache{opts: opts}
	perShard := opts.MaxMemoryBytes / numShards
	if perShard < 4096 {
		perShard = 4096
	}
	for i := range c.shards {
		c.shards[i].items = make(map[cacheKey]*entry, 64)
		c.shards[i].maxBytes = perShard
	}
	if !opts.DisablePacketCache {
		pktMem := opts.PacketCacheMaxMemoryBytes
		if pktMem <= 0 {
			pktMem = opts.MaxMemoryBytes / 2
			if pktMem < 4*1024*1024 {
				pktMem = 4 * 1024 * 1024
			}
		}
		c.packet = NewPacketCache(PacketOptions{
			MaxMemoryBytes:    pktMem,
			MinTTL:            opts.MinTTL,
			MaxTTL:            opts.MaxTTL,
			PrefetchThreshold: opts.PrefetchThreshold,
			PrefetchMinHits:   opts.PrefetchMinHits,
		})
	}
	return c
}

// PacketCache returns the integrated wire-bytes packet cache (nil when disabled).
func (c *Cache) PacketCache() *PacketCache {
	if c == nil {
		return nil
	}
	return c.packet
}

// ComputeTTL returns the effective cache TTL and negative-response flag for msg.
func (c *Cache) ComputeTTL(msg *dns.Msg) (uint32, bool) {
	return c.computeTTL(msg)
}

// hashKey computes a fast, allocation-free FNV-1a 64-bit hash of the normalized lookup tuple.
func hashKey(qname string, qtype, qclass uint16, do bool, view string) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	var h uint64 = offset64
	for i := 0; i < len(qname); i++ {
		ch := qname[i]
		if ch >= 'A' && ch <= 'Z' {
			ch += 'a' - 'A'
		}
		h ^= uint64(ch)
		h *= prime64
	}
	h ^= uint64(qtype)
	h *= prime64
	h ^= uint64(qclass)
	h *= prime64
	if do {
		h ^= 1
		h *= prime64
	}
	for i := 0; i < len(view); i++ {
		h ^= uint64(view[i])
		h *= prime64
	}
	return h
}

func restoreQNameCase(msg *dns.Msg, targetQName string) {
	if msg == nil || targetQName == "" {
		return
	}
	if len(msg.Question) > 0 && strings.EqualFold(msg.Question[0].Name, targetQName) {
		msg.Question[0].Name = targetQName
	}
	for _, rr := range msg.Answer {
		if rr != nil && strings.EqualFold(rr.Header().Name, targetQName) {
			rr.Header().Name = targetQName
		}
	}
	for _, rr := range msg.Ns {
		if rr != nil && strings.EqualFold(rr.Header().Name, targetQName) {
			rr.Header().Name = targetQName
		}
	}
	for _, rr := range msg.Extra {
		if rr != nil && rr.Header().Rrtype != dns.TypeOPT && strings.EqualFold(rr.Header().Name, targetQName) {
			rr.Header().Name = targetQName
		}
	}
}

func normalizeQName(qname string) string {
	// Fast path: avoid allocation when already lowercase.
	needsLower := false
	for i := 0; i < len(qname); i++ {
		if qname[i] >= 'A' && qname[i] <= 'Z' {
			needsLower = true
			break
		}
	}
	if !needsLower {
		return qname
	}
	return strings.ToLower(qname)
}

// Get looks up a fresh cached response. It adjusts RR TTLs to remaining lifetime
// and signals Prefetch when a hot entry is nearing expiration.
func (c *Cache) Get(qname string, qtype, qclass uint16, do bool, view string, reqID uint16) LookupResult {
	norm := normalizeQName(qname)
	h := hashKey(norm, qtype, qclass, do, view)
	sh := &c.shards[h&shardMask]
	key := cacheKey{qname: norm, qtype: qtype, qclass: qclass, do: do, view: view}
	now := time.Now().Unix()

	sh.mu.RLock()
	e, ok := sh.items[key]
	if !ok {
		sh.mu.RUnlock()
		c.misses.Add(1)
		return LookupResult{}
	}

	remaining := e.expiresAt - now
	if remaining <= 0 {
		sh.mu.RUnlock()
		c.misses.Add(1)
		return LookupResult{}
	}

	if e.failure {
		cloned := e.msg.Copy()
		cloned.Id = reqID
		restoreQNameCase(cloned, qname)
		edeCode := e.edeCode
		edeText := e.edeText
		sh.mu.RUnlock()
		c.failureHits.Add(1)
		return LookupResult{
			Msg:     cloned,
			Hit:     true,
			Failure: true,
			EDECode: edeCode,
			EDEText: edeText,
		}
	}

	hits := e.hits.Add(1)
	var shouldPrefetch bool
	if c.opts.PrefetchThreshold > 0 && e.origTTL > 10 && hits >= c.opts.PrefetchMinHits {
		thresholdSec := int64(float64(e.origTTL) * c.opts.PrefetchThreshold)
		if thresholdSec < 2 {
			thresholdSec = 2
		}
		if remaining <= thresholdSec && e.prefetching.CompareAndSwap(false, true) {
			shouldPrefetch = true
			c.prefetches.Add(1)
		}
	}

	elapsed := uint32(now - e.storedAt)
	cloned := cloneWithAdjustedTTL(e.msg, reqID, elapsed, uint32(remaining))
	restoreQNameCase(cloned, qname)
	neg := e.negative
	sh.mu.RUnlock()

	// Periodically promote hot entry to front without turning every read into a write lock.
	if hits&15 == 0 {
		sh.mu.Lock()
		if cur, exists := sh.items[key]; exists && cur == e {
			sh.moveToFront(e)
		}
		sh.mu.Unlock()
	}

	c.hits.Add(1)
	return LookupResult{
		Msg:      cloned,
		Hit:      true,
		Prefetch: shouldPrefetch,
		Negative: neg,
	}
}

// GetStale returns an expired entry within StaleMaxAge (RFC 8767) for upstream failure fallback.
func (c *Cache) GetStale(qname string, qtype, qclass uint16, do bool, view string, reqID uint16) LookupResult {
	if !c.opts.ServeStale {
		return LookupResult{}
	}
	norm := normalizeQName(qname)
	h := hashKey(norm, qtype, qclass, do, view)
	sh := &c.shards[h&shardMask]
	key := cacheKey{qname: norm, qtype: qtype, qclass: qclass, do: do, view: view}
	now := time.Now().Unix()

	sh.mu.RLock()
	e, ok := sh.items[key]
	if !ok || e.failure {
		sh.mu.RUnlock()
		return LookupResult{}
	}
	if now-e.expiresAt > int64(c.opts.StaleMaxAge) {
		sh.mu.RUnlock()
		return LookupResult{}
	}
	cloned := cloneWithFixedTTL(e.msg, reqID, staleTTL)
	restoreQNameCase(cloned, qname)
	neg := e.negative
	sh.mu.RUnlock()

	c.staleHits.Add(1)
	return LookupResult{
		Msg:      cloned,
		Hit:      true,
		Stale:    true,
		Negative: neg,
	}
}

// Set stores a DNS response in the appropriate shard, evicting LRU entries if needed.
func (c *Cache) Set(qname string, qtype, qclass uint16, do bool, view string, msg *dns.Msg) {
	if msg == nil || len(msg.Question) == 0 {
		return
	}
	// Do not cache transient server errors or truncated responses.
	if msg.Truncated || (msg.Rcode != dns.RcodeSuccess && msg.Rcode != dns.RcodeNameError) {
		return
	}

	ttl, negative := c.computeTTL(msg)
	if ttl == 0 {
		return
	}

	norm := normalizeQName(qname)
	h := hashKey(norm, qtype, qclass, do, view)
	sh := &c.shards[h&shardMask]
	key := cacheKey{qname: norm, qtype: qtype, qclass: qclass, do: do, view: view}

	storedMsg := msg.Copy()
	restoreQNameCase(storedMsg, norm)
	storedMsg.Compress = true
	wire, _ := storedMsg.Pack()
	sizeBytes := int64(entryFixed + len(norm) + len(view) + len(wire)*2)

	now := time.Now().Unix()
	ownCNAME := hasOwnerCNAME(msg.Answer, norm)
	e := &entry{
		key:         key,
		hash:        h,
		msg:         storedMsg,
		wire:        wire,
		storedAt:    now,
		expiresAt:   now + int64(ttl),
		origTTL:     ttl,
		negative:    negative,
		hasOwnCNAME: ownCNAME,
		sizeBytes:   sizeBytes,
	}

	sh.mu.Lock()
	if existing, ok := sh.items[key]; ok {
		sh.removeNode(existing)
		sh.memBytes -= existing.sizeBytes
		c.memUsed.Add(-existing.sizeBytes)
		c.entries.Add(-1)
	}
	sh.items[key] = e
	sh.addToFront(e)
	sh.memBytes += e.sizeBytes
	c.memUsed.Add(e.sizeBytes)
	c.entries.Add(1)

	for sh.memBytes > sh.maxBytes && sh.tail != nil {
		victim := sh.tail
		delete(sh.items, victim.key)
		sh.removeNode(victim)
		sh.memBytes -= victim.sizeBytes
		c.memUsed.Add(-victim.sizeBytes)
		c.entries.Add(-1)
		c.evictions.Add(1)
	}
	sh.mu.Unlock()

	// Stale-CNAME hijack guard (Technitium CacheZone pattern):
	// When a fresh positive response proves qname is now a direct non-CNAME record (e.g. A/AAAA),
	// immediately purge any stale CNAME cached at qname so it cannot shadow or conflict with the fresh RRset.
	// Conversely, when a fresh CNAME is cached, purge stale direct A/AAAA entries lacking that CNAME.
	if msg.Rcode == dns.RcodeSuccess && len(msg.Answer) > 0 {
		purged := false
		if qtype != dns.TypeCNAME && !ownCNAME {
			purged = c.deleteKey(norm, dns.TypeCNAME, qclass, do, view)
		} else if qtype == dns.TypeCNAME && ownCNAME {
			if c.deleteIfNoOwnCNAME(norm, dns.TypeA, qclass, do, view) {
				purged = true
			}
			if c.deleteIfNoOwnCNAME(norm, dns.TypeAAAA, qclass, do, view) {
				purged = true
			}
		}
		if purged && c.packet != nil {
			c.packet.FlushDomain(norm)
		}
	}
}

// SetFailure caches a short-lived RFC 9520 resolution failure (e.g. SERVFAIL/timeout).
// Guard invariant: a failure entry NEVER overwrites an existing valid OR servable-stale
// positive/negative entry in the cache. Returns true iff the failure entry was stored.
func (c *Cache) SetFailure(
	qname string,
	qtype, qclass uint16,
	do bool,
	view string,
	rcode int,
	edeCode uint16,
	edeText string,
) bool {
	if c.opts.DisableFailureCache || c.opts.FailureTTL == 0 {
		return false
	}
	ttl := c.opts.FailureTTL
	if ttl > maxFailureTTL {
		ttl = maxFailureTTL
	}
	if rcode == dns.RcodeSuccess {
		rcode = dns.RcodeServerFailure
	}
	if edeCode == 0 {
		edeCode = dns.ExtendedErrorCodeCachedError
	}

	norm := normalizeQName(qname)
	h := hashKey(norm, qtype, qclass, do, view)
	sh := &c.shards[h&shardMask]
	key := cacheKey{qname: norm, qtype: qtype, qclass: qclass, do: do, view: view}
	now := time.Now().Unix()

	sh.mu.Lock()
	if existing, ok := sh.items[key]; ok && !existing.failure {
		// Never overwrite a valid entry OR a servable-stale entry (RFC 9520 + RFC 8767).
		if existing.expiresAt > now {
			sh.mu.Unlock()
			return false
		}
		if c.opts.ServeStale && now-existing.expiresAt <= int64(c.opts.StaleMaxAge) {
			sh.mu.Unlock()
			return false
		}
		sh.removeNode(existing)
		sh.memBytes -= existing.sizeBytes
		c.memUsed.Add(-existing.sizeBytes)
		c.entries.Add(-1)
	} else if ok && existing.failure {
		sh.removeNode(existing)
		sh.memBytes -= existing.sizeBytes
		c.memUsed.Add(-existing.sizeBytes)
		c.entries.Add(-1)
	}

	failMsg := new(dns.Msg)
	failMsg.SetQuestion(norm, qtype)
	failMsg.Question[0].Qclass = qclass
	failMsg.Response = true
	failMsg.RecursionAvailable = true
	failMsg.Rcode = rcode

	sizeBytes := int64(entryFixed + len(norm) + len(view) + len(edeText) + 64)
	e := &entry{
		key:       key,
		hash:      h,
		msg:       failMsg,
		storedAt:  now,
		expiresAt: now + int64(ttl),
		origTTL:   ttl,
		failure:   true,
		edeCode:   edeCode,
		edeText:   edeText,
		sizeBytes: sizeBytes,
	}
	sh.items[key] = e
	sh.addToFront(e)
	sh.memBytes += e.sizeBytes
	c.memUsed.Add(e.sizeBytes)
	c.entries.Add(1)
	sh.mu.Unlock()
	return true
}

func (c *Cache) deleteKey(norm string, qtype, qclass uint16, do bool, view string) bool {
	h := hashKey(norm, qtype, qclass, do, view)
	sh := &c.shards[h&shardMask]
	key := cacheKey{qname: norm, qtype: qtype, qclass: qclass, do: do, view: view}
	sh.mu.Lock()
	existing, ok := sh.items[key]
	if !ok {
		sh.mu.Unlock()
		return false
	}
	delete(sh.items, key)
	sh.removeNode(existing)
	sh.memBytes -= existing.sizeBytes
	c.memUsed.Add(-existing.sizeBytes)
	c.entries.Add(-1)
	sh.mu.Unlock()
	return true
}

func (c *Cache) deleteIfNoOwnCNAME(norm string, qtype, qclass uint16, do bool, view string) bool {
	h := hashKey(norm, qtype, qclass, do, view)
	sh := &c.shards[h&shardMask]
	key := cacheKey{qname: norm, qtype: qtype, qclass: qclass, do: do, view: view}
	sh.mu.Lock()
	existing, ok := sh.items[key]
	if !ok || existing.failure || existing.hasOwnCNAME {
		sh.mu.Unlock()
		return false
	}
	delete(sh.items, key)
	sh.removeNode(existing)
	sh.memBytes -= existing.sizeBytes
	c.memUsed.Add(-existing.sizeBytes)
	c.entries.Add(-1)
	sh.mu.Unlock()
	return true
}

func hasOwnerCNAME(rrs []dns.RR, normOwner string) bool {
	for _, rr := range rrs {
		if cn, ok := rr.(*dns.CNAME); ok && strings.EqualFold(dns.Fqdn(cn.Hdr.Name), normOwner) {
			return true
		}
	}
	return false
}

// Flush removes all entries across all 256 shards (both RRset cache and wire PacketCache).
func (c *Cache) Flush() int64 {
	var removed int64
	for i := range c.shards {
		sh := &c.shards[i]
		sh.mu.Lock()
		n := int64(len(sh.items))
		removed += n
		c.memUsed.Add(-sh.memBytes)
		c.entries.Add(-n)
		sh.items = make(map[cacheKey]*entry, 64)
		sh.head = nil
		sh.tail = nil
		sh.memBytes = 0
		sh.mu.Unlock()
	}
	if c.packet != nil {
		removed += c.packet.Flush()
	}
	return removed
}

// FlushDomain removes cached entries matching a specific domain (and its subdomains).
func (c *Cache) FlushDomain(domain string) int64 {
	norm := dns.Fqdn(strings.ToLower(domain))
	suffix := "." + norm
	var removed int64
	for i := range c.shards {
		sh := &c.shards[i]
		sh.mu.Lock()
		for k, e := range sh.items {
			if k.qname == norm || strings.HasSuffix(k.qname, suffix) {
				delete(sh.items, k)
				sh.removeNode(e)
				sh.memBytes -= e.sizeBytes
				c.memUsed.Add(-e.sizeBytes)
				c.entries.Add(-1)
				removed++
			}
		}
		sh.mu.Unlock()
	}
	if c.packet != nil {
		removed += c.packet.FlushDomain(domain)
	}
	return removed
}

// Stats returns a snapshot of cache performance counters.
func (c *Cache) Stats() Stats {
	var pktStats PacketStats
	if c.packet != nil {
		pktStats = c.packet.Stats()
	}
	hits := c.hits.Load() + pktStats.Hits
	misses := c.misses.Load()
	var ratio float64
	if total := hits + misses; total > 0 {
		ratio = float64(hits) / float64(total)
	}
	return Stats{
		Hits:        hits,
		Misses:      misses,
		StaleHits:   c.staleHits.Load(),
		FailureHits: c.failureHits.Load(),
		Prefetches:  c.prefetches.Load(),
		Evictions:   c.evictions.Load() + pktStats.Evictions,
		Entries:     c.entries.Load() + pktStats.Entries,
		MemoryUsed:  c.memUsed.Load() + pktStats.MemoryUsed,
		HitRatio:    ratio,
		PacketCache: pktStats,
	}
}

func (c *Cache) computeTTL(msg *dns.Msg) (uint32, bool) {
	isNeg := msg.Rcode == dns.RcodeNameError || len(msg.Answer) == 0
	if isNeg {
		ttl := c.opts.NegativeTTL
		for _, rr := range msg.Ns {
			if soa, ok := rr.(*dns.SOA); ok {
				soaTTL := soa.Minttl
				if soa.Hdr.Ttl < soaTTL {
					soaTTL = soa.Hdr.Ttl
				}
				if soaTTL > 0 && soaTTL < ttl {
					ttl = soaTTL
				}
				break
			}
		}
		return clampTTL(ttl, c.opts.MinTTL, c.opts.MaxTTL), true
	}

	var minTTL uint32 = ^uint32(0)
	for _, rr := range msg.Answer {
		if rr.Header().Ttl < minTTL {
			minTTL = rr.Header().Ttl
		}
	}
	if minTTL == ^uint32(0) {
		minTTL = c.opts.NegativeTTL
	}
	return clampTTL(minTTL, c.opts.MinTTL, c.opts.MaxTTL), false
}

func clampTTL(ttl, minTTL, maxTTL uint32) uint32 {
	if ttl < minTTL {
		ttl = minTTL
	}
	if maxTTL > 0 && ttl > maxTTL {
		ttl = maxTTL
	}
	return ttl
}

func cloneWithAdjustedTTL(src *dns.Msg, reqID uint16, elapsed, floor uint32) *dns.Msg {
	dst := src.Copy()
	dst.Id = reqID
	adjustSection := func(rrs []dns.RR) {
		for _, rr := range rrs {
			hdr := rr.Header()
			if hdr.Rrtype == dns.TypeOPT {
				continue
			}
			if hdr.Ttl > elapsed {
				hdr.Ttl -= elapsed
			} else {
				hdr.Ttl = floor
				if hdr.Ttl == 0 {
					hdr.Ttl = 1
				}
			}
		}
	}
	adjustSection(dst.Answer)
	adjustSection(dst.Ns)
	adjustSection(dst.Extra)
	return dst
}

func cloneWithFixedTTL(src *dns.Msg, reqID uint16, ttl uint32) *dns.Msg {
	dst := src.Copy()
	dst.Id = reqID
	for _, section := range [][]dns.RR{dst.Answer, dst.Ns, dst.Extra} {
		for _, rr := range section {
			if rr.Header().Rrtype != dns.TypeOPT {
				rr.Header().Ttl = ttl
			}
		}
	}
	return dst
}

// Intrusive LRU list helpers (caller must hold sh.mu.Lock).

func (sh *shard) addToFront(e *entry) {
	e.prev = nil
	e.next = sh.head
	if sh.head != nil {
		sh.head.prev = e
	}
	sh.head = e
	if sh.tail == nil {
		sh.tail = e
	}
}

func (sh *shard) removeNode(e *entry) {
	if e.prev != nil {
		e.prev.next = e.next
	} else {
		sh.head = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else {
		sh.tail = e.prev
	}
	e.prev = nil
	e.next = nil
}

func (sh *shard) moveToFront(e *entry) {
	if sh.head == e {
		return
	}
	sh.removeNode(e)
	sh.addToFront(e)
}
