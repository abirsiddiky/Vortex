package cache

import (
	"encoding/binary"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

const (
	packetNumShards  = 256
	packetShardMask  = packetNumShards - 1
	packetEntryFixed = 128
	ednsOptNSID      = 3
	ednsOptECS       = 8
	ednsOptCookie    = 10
)

// PacketOrigin distinguishes authoritative wire cache hits from recursive/forwarded ones.
type PacketOrigin uint8

const (
	PacketOriginCached PacketOrigin = iota
	PacketOriginAuthoritative
)

// PacketOptions configures the sharded wire-bytes packet cache.
type PacketOptions struct {
	MaxMemoryBytes    int64
	MinTTL            uint32
	MaxTTL            uint32
	PrefetchThreshold float64
	PrefetchMinHits   uint64
}

// PacketStats reports wire packet cache performance counters.
type PacketStats struct {
	Hits            uint64 `json:"hits"`
	Misses          uint64 `json:"misses"`
	DeferredLookups uint64 `json:"deferred_lookups"`
	DeferredInserts uint64 `json:"deferred_inserts"`
	Evictions       uint64 `json:"evictions"`
	Entries         int64  `json:"entries"`
	MemoryUsed      int64  `json:"memory_used_bytes"`
}

// WireQuestion holds zero-allocation parsed metadata from an incoming raw DNS query packet.
type WireQuestion struct {
	QNameStart int    // always 12 for standard DNS packets
	QNameEnd   int    // byte offset immediately after the root 0x00 label
	QType      uint16
	QClass     uint16
	TxID       uint16
	RD         bool
	CD         bool
	DO         bool
	UDPSize    uint16
	HasECS     bool
	HasNSID    bool
	HasTSIG    bool
	Cacheable  bool
}

// ParseWireQuestion parses header, single question, and EDNS0 options directly from raw DNS wire bytes
// without heap allocations. Populates lowerDottedBuf with lowercase FQDN ("example.com.") and returns its length.
func ParseWireQuestion(wire []byte, lowerDottedBuf []byte) (WireQuestion, int, bool) {
	if len(wire) < 12 {
		return WireQuestion{}, 0, false
	}
	flags := binary.BigEndian.Uint16(wire[2:4])
	qr := (flags >> 15) & 1
	opcode := (flags >> 11) & 0xF
	qdCount := binary.BigEndian.Uint16(wire[4:6])
	anCount := binary.BigEndian.Uint16(wire[6:8])
	nsCount := binary.BigEndian.Uint16(wire[8:10])
	arCount := binary.BigEndian.Uint16(wire[10:12])

	if qr != 0 || opcode != 0 || qdCount != 1 {
		return WireQuestion{}, 0, false
	}

	off := 12
	outLen := 0
	for {
		if off >= len(wire) {
			return WireQuestion{}, 0, false
		}
		l := int(wire[off])
		off++
		if l == 0 {
			break
		}
		// Reject compression pointers in question section (non-standard / malformed)
		if l&0xC0 != 0 || off+l > len(wire) {
			return WireQuestion{}, 0, false
		}
		if outLen+l+1 > len(lowerDottedBuf) {
			return WireQuestion{}, 0, false
		}
		for i := 0; i < l; i++ {
			ch := wire[off+i]
			if ch >= 'A' && ch <= 'Z' {
				ch += 'a' - 'A'
			}
			lowerDottedBuf[outLen] = ch
			outLen++
		}
		lowerDottedBuf[outLen] = '.'
		outLen++
		off += l
	}
	if outLen == 0 && len(lowerDottedBuf) > 0 {
		lowerDottedBuf[0] = '.'
		outLen = 1
	}
	qnameEnd := off
	if off+4 > len(wire) {
		return WireQuestion{}, 0, false
	}
	qtype := binary.BigEndian.Uint16(wire[off : off+2])
	qclass := binary.BigEndian.Uint16(wire[off+2 : off+4])
	off += 4

	wq := WireQuestion{
		QNameStart: 12,
		QNameEnd:   qnameEnd,
		QType:      qtype,
		QClass:     qclass,
		TxID:       binary.BigEndian.Uint16(wire[0:2]),
		RD:         (wire[2] & 0x01) != 0,
		CD:         (wire[3] & 0x10) != 0,
		UDPSize:    512,
		Cacheable:  anCount == 0 && nsCount == 0,
	}

	// Scan Additional section for OPT (EDNS0) / TSIG without allocating.
	if anCount == 0 && nsCount == 0 && arCount > 0 {
		cur := off
		for i := uint16(0); i < arCount; i++ {
			next, ok := skipWireName(wire, cur)
			if !ok || next+10 > len(wire) {
				wq.Cacheable = false
				break
			}
			rrType := binary.BigEndian.Uint16(wire[next : next+2])
			rrClass := binary.BigEndian.Uint16(wire[next+2 : next+4])
			rrTTL := binary.BigEndian.Uint32(wire[next+4 : next+8])
			rdLen := int(binary.BigEndian.Uint16(wire[next+8 : next+10]))
			rdataStart := next + 10
			if rdataStart+rdLen > len(wire) {
				wq.Cacheable = false
				break
			}
			switch rrType {
			case dns.TypeOPT:
				if rrClass > wq.UDPSize {
					wq.UDPSize = rrClass
				}
				if (rrTTL & 0x8000) != 0 {
					wq.DO = true
				}
				// Inspect EDNS0 options: ignore COOKIE (code 10), bypass packet cache on ECS/NSID.
				optCur := rdataStart
				optEnd := rdataStart + rdLen
				for optCur+4 <= optEnd {
					optCode := binary.BigEndian.Uint16(wire[optCur : optCur+2])
					optLen := int(binary.BigEndian.Uint16(wire[optCur+2 : optCur+4]))
					optCur += 4 + optLen
					if optCur > optEnd {
						break
					}
					switch optCode {
					case ednsOptECS:
						wq.HasECS = true
						wq.Cacheable = false
					case ednsOptNSID:
						wq.HasNSID = true
						wq.Cacheable = false
					case ednsOptCookie:
						// Intentionally ignored so clients with distinct cookies share cached packets.
					}
				}
			case dns.TypeTSIG:
				wq.HasTSIG = true
				wq.Cacheable = false
			}
			cur = rdataStart + rdLen
		}
	}

	return wq, outLen, true
}

// packetKey is a pointer-free value key (0 Go GC scan overhead).
type packetKey struct {
	h1       uint64
	h2       uint64
	viewHash uint64
	qtype    uint16
	qclass   uint16
	flags    uint8 // bit 0: DO, bit 1: CD, bit 2: isTCP
}

type packetEntry struct {
	key         packetKey
	qnameWire   []byte   // lowercased wire QNAME for exact collision-free verification
	qnameStr    string   // pre-interned dotted lowercase FQDN (0 allocs for stats logging)
	wire        []byte   // pre-packed DNS response wire bytes
	ttlOffsets  []uint16 // exact byte offsets of every non-OPT RR's 4-byte TTL field
	qnameEnd    uint16
	storedAt    int64 // unix seconds
	expiresAt   int64 // unix seconds
	origTTL     uint32
	rcode       uint8
	origin      PacketOrigin
	sizeBytes   int64
	hits        atomic.Uint64
	prefetching atomic.Bool

	// Intrusive FIFO queue links (insert order — hits NEVER mutate links!)
	prev *packetEntry
	next *packetEntry
}

type packetShard struct {
	mu       sync.RWMutex
	items    map[packetKey]*packetEntry
	head     *packetEntry // newest inserted
	tail     *packetEntry // oldest inserted (evicted first)
	memBytes int64
	maxBytes int64
}

// PacketCache is a 256-shard, non-blocking (TryRLock), FIFO-evicted DNS wire-packet cache.
// Cached hits patch transaction ID, RD bit, 0x20 QNAME case, and RR TTLs directly into a
// caller-supplied buffer with zero heap allocations and zero write-lock escalations.
type PacketCache struct {
	shards [packetNumShards]packetShard
	opts   PacketOptions

	hits            atomic.Uint64
	misses          atomic.Uint64
	deferredLookups atomic.Uint64
	deferredInserts atomic.Uint64
	evictions       atomic.Uint64
	entries         atomic.Int64
	memUsed         atomic.Int64
}

// NewPacketCache initializes a 256-shard wire PacketCache.
func NewPacketCache(opts PacketOptions) *PacketCache {
	if opts.MaxMemoryBytes <= 0 {
		opts.MaxMemoryBytes = 64 * 1024 * 1024
	}
	if opts.MaxTTL == 0 {
		opts.MaxTTL = 86400
	}
	pc := &PacketCache{opts: opts}
	perShard := opts.MaxMemoryBytes / packetNumShards
	if perShard < 4096 {
		perShard = 4096
	}
	for i := range pc.shards {
		pc.shards[i].items = make(map[packetKey]*packetEntry, 64)
		pc.shards[i].maxBytes = perShard
	}
	return pc
}

func makePacketKey(qnameWire []byte, qtype, qclass uint16, do, cd, isTCP bool, view string) packetKey {
	const (
		offset1 = 14695981039346656037
		prime1  = 1099511628211
		offset2 = 0x9e3779b97f4a7c15
		prime2  = 0xbf58476d1ce4e5b9
	)
	var h1 uint64 = offset1
	var h2 uint64 = offset2
	for _, b := range qnameWire {
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		h1 ^= uint64(b)
		h1 *= prime1
		h2 ^= uint64(b)
		h2 *= prime2
	}
	var vh uint64 = offset1
	for i := 0; i < len(view); i++ {
		vh ^= uint64(view[i])
		vh *= prime1
	}
	var flags uint8
	if do {
		flags |= 1 << 0
	}
	if cd {
		flags |= 1 << 1
	}
	if isTCP {
		flags |= 1 << 2
	}
	return packetKey{
		h1:       h1,
		h2:       h2,
		viewHash: vh,
		qtype:    qtype,
		qclass:   qclass,
		flags:    flags,
	}
}

// GetWire performs a non-blocking (TryRLock) lookup and copies/patches the cached response
// directly into dstBuf with zero heap allocations.
func (pc *PacketCache) GetWire(
	reqWire []byte,
	wq WireQuestion,
	view string,
	isTCP bool,
	dstBuf []byte,
) (out []byte, qname string, rcode int, origin PacketOrigin, hit bool, prefetch bool) {
	if !wq.Cacheable || wq.QNameEnd > len(reqWire) || wq.QNameStart >= wq.QNameEnd {
		pc.misses.Add(1)
		return nil, "", 0, 0, false, false
	}
	return pc.getByWireName(
		reqWire[wq.QNameStart:wq.QNameEnd],
		wq.QType, wq.QClass, wq.TxID, wq.RD, wq.DO, wq.CD, wq.UDPSize,
		view, isTCP, dstBuf,
	)
}

// GetWireForMsg performs a non-blocking (TryRLock) lookup from an already-unpacked dns.Msg
// and writes the patched response wire bytes directly into dstBuf with zero heap allocations.
func (pc *PacketCache) GetWireForMsg(
	req *dns.Msg,
	view string,
	isTCP bool,
	dstBuf []byte,
) (out []byte, qname string, rcode int, origin PacketOrigin, hit bool, prefetch bool) {
	if req == nil || req.Response || req.Opcode != dns.OpcodeQuery || len(req.Question) != 1 || len(req.Answer) != 0 || len(req.Ns) != 0 {
		pc.misses.Add(1)
		return nil, "", 0, 0, false, false
	}
	do, udpSize, cacheable := inspectMsgEDNS(req)
	if !cacheable {
		pc.misses.Add(1)
		return nil, "", 0, 0, false, false
	}
	q := req.Question[0]
	var wireNameBuf [256]byte
	n, ok := encodeWireName(q.Name, wireNameBuf[:])
	if !ok {
		pc.misses.Add(1)
		return nil, "", 0, 0, false, false
	}
	return pc.getByWireName(
		wireNameBuf[:n],
		q.Qtype, q.Qclass, req.Id, req.RecursionDesired, do, req.CheckingDisabled, udpSize,
		view, isTCP, dstBuf,
	)
}

func (pc *PacketCache) getByWireName(
	reqQName []byte,
	qtype, qclass, txID uint16,
	rd, do, cd bool,
	udpSize uint16,
	view string,
	isTCP bool,
	dstBuf []byte,
) (out []byte, qname string, rcode int, origin PacketOrigin, hit bool, prefetch bool) {
	key := makePacketKey(reqQName, qtype, qclass, do, cd, isTCP, view)
	sh := &pc.shards[key.h1&packetShardMask]

	if !sh.mu.TryRLock() {
		pc.deferredLookups.Add(1)
		return nil, "", 0, 0, false, false
	}

	e, ok := sh.items[key]
	if !ok {
		sh.mu.RUnlock()
		pc.misses.Add(1)
		return nil, "", 0, 0, false, false
	}

	now := time.Now().Unix()
	remaining := e.expiresAt - now
	if remaining <= 0 || !equalWireNameLower(reqQName, e.qnameWire) {
		sh.mu.RUnlock()
		pc.misses.Add(1)
		return nil, "", 0, 0, false, false
	}

	// Ensure response fits caller's UDP size budget (and dstBuf).
	if (!isTCP && len(e.wire) > int(udpSize)) || len(e.wire) > cap(dstBuf) {
		sh.mu.RUnlock()
		pc.misses.Add(1)
		return nil, "", 0, 0, false, false
	}

	out = dstBuf[:len(e.wire)]
	copy(out, e.wire)

	// 1. Patch Transaction ID
	binary.BigEndian.PutUint16(out[0:2], txID)

	// 2. Patch RD bit from client request
	if rd {
		out[2] |= 0x01
	} else {
		out[2] &^= 0x01
	}

	// 3. Preserve exact 0x20 QNAME capitalization from client query
	qnameEnd := 12 + len(reqQName)
	if int(e.qnameEnd) == qnameEnd && qnameEnd <= len(out) {
		copy(out[12:qnameEnd], reqQName)
	}

	// 4. Age down every non-OPT RR TTL in place
	elapsed := uint32(0)
	if now > e.storedAt {
		elapsed = uint32(now - e.storedAt)
	}
	if elapsed > 0 {
		for _, off := range e.ttlOffsets {
			i := int(off)
			if i+4 <= len(out) {
				ttl := binary.BigEndian.Uint32(out[i : i+4])
				if ttl > elapsed {
					ttl -= elapsed
				} else {
					ttl = 1
				}
				binary.BigEndian.PutUint32(out[i:i+4], ttl)
			}
		}
	}

	// 5. Prefetch check (hot entries nearing expiration)
	hits := e.hits.Add(1)
	if pc.opts.PrefetchThreshold > 0 && e.origTTL > 10 && hits >= pc.opts.PrefetchMinHits {
		thresh := int64(float64(e.origTTL) * pc.opts.PrefetchThreshold)
		if thresh < 2 {
			thresh = 2
		}
		if remaining <= thresh && e.prefetching.CompareAndSwap(false, true) {
			prefetch = true
		}
	}

	qname = e.qnameStr
	rcode = int(e.rcode)
	origin = e.origin
	sh.mu.RUnlock()

	pc.hits.Add(1)
	return out, qname, rcode, origin, true, prefetch
}

// SetWireForMsg stores a packed response packet keyed by req's normalized question and flags.
func (pc *PacketCache) SetWireForMsg(
	req *dns.Msg,
	view string,
	isTCP bool,
	respWire []byte,
	ttl uint32,
	origin PacketOrigin,
) {
	if req == nil || len(req.Question) != 1 || ttl == 0 || len(respWire) < 12 {
		return
	}
	do, _, cacheable := inspectMsgEDNS(req)
	if !cacheable {
		return
	}
	var wireNameBuf [256]byte
	n, ok := encodeWireName(req.Question[0].Name, wireNameBuf[:])
	if !ok {
		return
	}
	q := req.Question[0]
	pc.setByWireName(wireNameBuf[:n], q.Qtype, q.Qclass, do, req.CheckingDisabled, view, isTCP, respWire, ttl, origin)
}

// SetWire inserts a serialized DNS response packet into the appropriate shard using non-blocking TryLock.
// It records all RR TTL byte offsets once so future hits patch TTLs in O(RR count) with zero allocations.
func (pc *PacketCache) SetWire(
	reqWire []byte,
	wq WireQuestion,
	view string,
	isTCP bool,
	respWire []byte,
	ttl uint32,
	origin PacketOrigin,
) {
	if !wq.Cacheable || wq.QNameEnd > len(reqWire) || wq.QNameStart >= wq.QNameEnd {
		return
	}
	pc.setByWireName(reqWire[wq.QNameStart:wq.QNameEnd], wq.QType, wq.QClass, wq.DO, wq.CD, view, isTCP, respWire, ttl, origin)
}

func (pc *PacketCache) setByWireName(
	reqQName []byte,
	qtype, qclass uint16,
	do, cd bool,
	view string,
	isTCP bool,
	respWire []byte,
	ttl uint32,
	origin PacketOrigin,
) {
	if ttl == 0 || len(respWire) < 12 {
		return
	}
	// Do not cache truncated responses or transient error rcodes.
	if (respWire[2] & 0x02) != 0 {
		return
	}
	rcode := respWire[3] & 0x0F
	if rcode != dns.RcodeSuccess && rcode != dns.RcodeNameError {
		return
	}

	ttl = clampTTL(ttl, pc.opts.MinTTL, pc.opts.MaxTTL)
	if ttl == 0 {
		return
	}

	ttlOffsets, respQNameEnd, ok := scanWireTTLOffsets(respWire)
	if !ok {
		return
	}

	lowerQName := make([]byte, len(reqQName))
	for i, b := range reqQName {
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		lowerQName[i] = b
	}
	var dottedBuf [256]byte
	dn := wireNameToDotted(lowerQName, dottedBuf[:])
	qnameStr := string(dottedBuf[:dn])

	wireCopy := make([]byte, len(respWire))
	copy(wireCopy, respWire)
	// Store canonical lowercase QNAME in the cached wire packet; hits overwrite [12:qnameEnd] with reqQName.
	if int(respQNameEnd) == 12+len(lowerQName) && int(respQNameEnd) <= len(wireCopy) {
		copy(wireCopy[12:respQNameEnd], lowerQName)
	}

	key := makePacketKey(lowerQName, qtype, qclass, do, cd, isTCP, view)
	sh := &pc.shards[key.h1&packetShardMask]

	if !sh.mu.TryLock() {
		pc.deferredInserts.Add(1)
		return
	}

	now := time.Now().Unix()
	sizeBytes := int64(packetEntryFixed + len(lowerQName) + len(qnameStr) + len(wireCopy) + len(ttlOffsets)*2)
	e := &packetEntry{
		key:        key,
		qnameWire:  lowerQName,
		qnameStr:   qnameStr,
		wire:       wireCopy,
		ttlOffsets: ttlOffsets,
		qnameEnd:   respQNameEnd,
		storedAt:   now,
		expiresAt:  now + int64(ttl),
		origTTL:    ttl,
		rcode:      rcode,
		origin:     origin,
		sizeBytes:  sizeBytes,
	}

	if existing, exists := sh.items[key]; exists {
		sh.remove(existing)
		sh.memBytes -= existing.sizeBytes
		pc.memUsed.Add(-existing.sizeBytes)
		pc.entries.Add(-1)
	}
	sh.items[key] = e
	sh.pushFront(e)
	sh.memBytes += e.sizeBytes
	pc.memUsed.Add(e.sizeBytes)
	pc.entries.Add(1)

	for sh.memBytes > sh.maxBytes && sh.tail != nil {
		victim := sh.tail
		delete(sh.items, victim.key)
		sh.remove(victim)
		sh.memBytes -= victim.sizeBytes
		pc.memUsed.Add(-victim.sizeBytes)
		pc.entries.Add(-1)
		pc.evictions.Add(1)
	}
	sh.mu.Unlock()
}

// Flush removes all cached wire packets across all 256 shards.
func (pc *PacketCache) Flush() int64 {
	var removed int64
	for i := range pc.shards {
		sh := &pc.shards[i]
		sh.mu.Lock()
		n := int64(len(sh.items))
		removed += n
		pc.memUsed.Add(-sh.memBytes)
		pc.entries.Add(-n)
		sh.items = make(map[packetKey]*packetEntry, 64)
		sh.head = nil
		sh.tail = nil
		sh.memBytes = 0
		sh.mu.Unlock()
	}
	return removed
}

// FlushDomain evicts all cached wire packets matching domain or any of its subdomains.
func (pc *PacketCache) FlushDomain(domain string) int64 {
	norm := dns.Fqdn(strings.ToLower(domain))
	suffix := "." + norm
	var buf [256]byte
	var removed int64

	for i := range pc.shards {
		sh := &pc.shards[i]
		sh.mu.Lock()
		for k, e := range sh.items {
			n := wireNameToDotted(e.qnameWire, buf[:])
			name := string(buf[:n])
			if name == norm || strings.HasSuffix(name, suffix) {
				delete(sh.items, k)
				sh.remove(e)
				sh.memBytes -= e.sizeBytes
				pc.memUsed.Add(-e.sizeBytes)
				pc.entries.Add(-1)
				removed++
			}
		}
		sh.mu.Unlock()
	}
	return removed
}

// Stats returns a snapshot of wire packet cache counters.
func (pc *PacketCache) Stats() PacketStats {
	return PacketStats{
		Hits:            pc.hits.Load(),
		Misses:          pc.misses.Load(),
		DeferredLookups: pc.deferredLookups.Load(),
		DeferredInserts: pc.deferredInserts.Load(),
		Evictions:       pc.evictions.Load(),
		Entries:         pc.entries.Load(),
		MemoryUsed:      pc.memUsed.Load(),
	}
}

func (sh *packetShard) pushFront(e *packetEntry) {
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

func (sh *packetShard) remove(e *packetEntry) {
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

// scanWireTTLOffsets walks a packed DNS response once and records the exact 4-byte TTL offset
// for every non-OPT resource record across Answer, Authority, and Additional sections.
func scanWireTTLOffsets(wire []byte) ([]uint16, uint16, bool) {
	if len(wire) < 12 {
		return nil, 0, false
	}
	qdCount := int(binary.BigEndian.Uint16(wire[4:6]))
	anCount := int(binary.BigEndian.Uint16(wire[6:8]))
	nsCount := int(binary.BigEndian.Uint16(wire[8:10]))
	arCount := int(binary.BigEndian.Uint16(wire[10:12]))

	off := 12
	var qnameEnd uint16
	for i := 0; i < qdCount; i++ {
		next, ok := skipWireName(wire, off)
		if !ok || next+4 > len(wire) {
			return nil, 0, false
		}
		if i == 0 {
			qnameEnd = uint16(next)
		}
		off = next + 4
	}

	totalRRs := anCount + nsCount + arCount
	offsets := make([]uint16, 0, totalRRs)
	for i := 0; i < totalRRs; i++ {
		next, ok := skipWireName(wire, off)
		if !ok || next+10 > len(wire) {
			return nil, 0, false
		}
		rrType := binary.BigEndian.Uint16(wire[next : next+2])
		rdLen := int(binary.BigEndian.Uint16(wire[next+8 : next+10]))
		if next+10+rdLen > len(wire) {
			return nil, 0, false
		}
		if rrType != dns.TypeOPT && rrType != dns.TypeTSIG {
			offsets = append(offsets, uint16(next+4))
		}
		off = next + 10 + rdLen
	}
	return offsets, qnameEnd, true
}

func skipWireName(wire []byte, off int) (int, bool) {
	for {
		if off >= len(wire) {
			return 0, false
		}
		l := int(wire[off])
		if l == 0 {
			return off + 1, true
		}
		if l&0xC0 == 0xC0 {
			if off+2 > len(wire) {
				return 0, false
			}
			return off + 2, true
		}
		if l&0xC0 != 0 {
			return 0, false
		}
		off += 1 + l
		if off > len(wire) {
			return 0, false
		}
	}
}

func equalWireNameLower(a, lowerB []byte) bool {
	if len(a) != len(lowerB) {
		return false
	}
	for i, ch := range a {
		if ch >= 'A' && ch <= 'Z' {
			ch += 'a' - 'A'
		}
		if ch != lowerB[i] {
			return false
		}
	}
	return true
}

func wireNameToDotted(wireName, dst []byte) int {
	off := 0
	out := 0
	for off < len(wireName) {
		l := int(wireName[off])
		off++
		if l == 0 {
			break
		}
		if off+l > len(wireName) || out+l+1 > len(dst) {
			break
		}
		copy(dst[out:out+l], wireName[off:off+l])
		out += l
		dst[out] = '.'
		out++
		off += l
	}
	if out == 0 && len(dst) > 0 {
		dst[0] = '.'
		return 1
	}
	return out
}

// encodeWireName writes dotted FQDN ("example.com.") into DNS wire label format without allocating.
func encodeWireName(name string, dst []byte) (int, bool) {
	if name == "" || name == "." {
		if len(dst) < 1 {
			return 0, false
		}
		dst[0] = 0
		return 1, true
	}
	end := len(name)
	if name[end-1] == '.' {
		end--
	}
	out := 0
	labelStart := 0
	for i := 0; i <= end; i++ {
		if i == end || name[i] == '.' {
			l := i - labelStart
			if l == 0 || l > 63 || out+1+l+1 > len(dst) {
				return 0, false
			}
			dst[out] = byte(l)
			out++
			copy(dst[out:out+l], name[labelStart:i])
			out += l
			labelStart = i + 1
		}
	}
	dst[out] = 0
	return out + 1, true
}

func inspectMsgEDNS(req *dns.Msg) (do bool, udpSize uint16, cacheable bool) {
	udpSize = 512
	cacheable = true
	if req.IsTsig() != nil {
		return false, udpSize, false
	}
	if opt := req.IsEdns0(); opt != nil {
		do = opt.Do()
		if sz := opt.UDPSize(); sz > udpSize {
			udpSize = sz
		}
		for _, o := range opt.Option {
			switch o.Option() {
			case dns.EDNS0SUBNET, dns.EDNS0NSID:
				return do, udpSize, false
			case dns.EDNS0COOKIE:
				// Ignored so distinct client cookies share cached packets.
			}
		}
	}
	return do, udpSize, true
}
