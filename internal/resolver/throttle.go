package resolver

import (
	"strings"
	"sync"
	"time"
)

// ThrottleReason classifies why an upstream or authoritative server was penalized.
type ThrottleReason uint8

const (
	ThrottleTimeout ThrottleReason = iota + 1
	ThrottleServFail
	ThrottleRefused
	ThrottleParseError
	ThrottleLame
)

type queryThrottleKey struct {
	addr  string
	qname string
	qtype uint16
}

type throttleEntry struct {
	fails     int
	untilNano int64
}

type serverDownEntry struct {
	consecFails int
	untilNano   int64
}

const maxThrottleEntries = 32768

// ThrottleTable tracks failing authoritative/upstream servers at two granularities:
// (1) per-IP consecutive failures (ServerDown) and (2) per-(IP, qname, qtype) failures.
// Invariants: NEVER throttles root hints (".") and NEVER throttles a sole forwarder on SERVFAIL.
type ThrottleTable struct {
	mu               sync.RWMutex
	serverDown       map[string]*serverDownEntry
	queryThrottle    map[queryThrottleKey]*throttleEntry
	serverDownFails  int
	serverDownWindow time.Duration
}

// NewThrottleTable constructs a granular failure throttle table.
func NewThrottleTable(serverDownFails int, serverDownWindow time.Duration) *ThrottleTable {
	if serverDownFails <= 0 {
		serverDownFails = 5
	}
	if serverDownWindow <= 0 {
		serverDownWindow = 30 * time.Second
	}
	return &ThrottleTable{
		serverDown:       make(map[string]*serverDownEntry, 256),
		queryThrottle:    make(map[queryThrottleKey]*throttleEntry, 512),
		serverDownFails:  serverDownFails,
		serverDownWindow: serverDownWindow,
	}
}

// IsThrottled returns true if addr (or the specific (addr, qname, qtype) tuple) is currently throttled.
// Root hint servers are never throttled.
func (t *ThrottleTable) IsThrottled(addr, qname string, qtype uint16, isRoot bool, now time.Time) bool {
	if isRoot {
		return false
	}
	nowNano := now.UnixNano()
	t.mu.RLock()
	defer t.mu.RUnlock()

	if sd, ok := t.serverDown[addr]; ok && sd.untilNano > nowNano {
		return true
	}
	key := queryThrottleKey{addr: addr, qname: strings.ToLower(qname), qtype: qtype}
	if qt, ok := t.queryThrottle[key]; ok && qt.untilNano > nowNano {
		return true
	}
	return false
}

// RecordFailure increments failure counters and activates per-query or ServerDown throttling.
func (t *ThrottleTable) RecordFailure(
	addr, qname string,
	qtype uint16,
	reason ThrottleReason,
	isRoot bool,
	isSoleForwarder bool,
	now time.Time,
) {
	// Never blackhole root servers or the only configured forwarder on SERVFAIL.
	if isRoot || (isSoleForwarder && reason == ThrottleServFail) {
		return
	}

	nowNano := now.UnixNano()
	var threshold int
	var ttl time.Duration
	countsAsServerDown := false

	switch reason {
	case ThrottleTimeout:
		threshold, ttl = 3, 10*time.Second
		countsAsServerDown = true
	case ThrottleServFail, ThrottleRefused:
		threshold, ttl = 2, 30*time.Second
	case ThrottleParseError:
		threshold, ttl = 2, 60*time.Second
		countsAsServerDown = true
	case ThrottleLame:
		threshold, ttl = 2, 60*time.Second
	default:
		threshold, ttl = 3, 15*time.Second
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if len(t.queryThrottle) >= maxThrottleEntries {
		for k, v := range t.queryThrottle {
			if v.untilNano <= nowNano {
				delete(t.queryThrottle, k)
			}
		}
	}

	key := queryThrottleKey{addr: addr, qname: strings.ToLower(qname), qtype: qtype}
	qt, ok := t.queryThrottle[key]
	if !ok {
		qt = &throttleEntry{}
		t.queryThrottle[key] = qt
	}
	qt.fails++
	if qt.fails >= threshold {
		qt.untilNano = now.Add(ttl).UnixNano()
	}

	if countsAsServerDown {
		sd, ok := t.serverDown[addr]
		if !ok {
			sd = &serverDownEntry{}
			t.serverDown[addr] = sd
		}
		sd.consecFails++
		if sd.consecFails >= t.serverDownFails {
			sd.untilNano = now.Add(t.serverDownWindow).UnixNano()
		}
	}
}

// ClearIP resets consecutive failure state after a healthy response from addr.
func (t *ThrottleTable) ClearIP(addr string) {
	t.mu.Lock()
	delete(t.serverDown, addr)
	t.mu.Unlock()
}

// ActiveCount returns the number of currently active throttled entries (server-down + per-query).
func (t *ThrottleTable) ActiveCount(now time.Time) int {
	nowNano := now.UnixNano()
	count := 0
	t.mu.RLock()
	for _, sd := range t.serverDown {
		if sd.untilNano > nowNano {
			count++
		}
	}
	for _, qt := range t.queryThrottle {
		if qt.untilNano > nowNano {
			count++
		}
	}
	t.mu.RUnlock()
	return count
}
