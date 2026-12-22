package filter

// DomainSet is an ultra-compact, pointer-free, open-addressed 128-bit hash set
// designed to store 5,000,000+ domains in < 170 MB RAM (including optional 4-byte
// packed rule provenance) with zero Go GC scan overhead and O(label count)
// zero-allocation suffix lookups.
//
// Each slot is 16 bytes (two uint64 hashes from independent seeds) plus an optional
// parallel 4-byte uint32 provenance array allocated lazily only when provenance is stored.
type hash128 struct {
	h1 uint64
	h2 uint64
}

// RuleSourceKind tags the provenance of a compiled filter entry inside a 32-bit packed meta word.
type RuleSourceKind uint8

const (
	SourceNone       RuleSourceKind = 0
	SourceBlocklist  RuleSourceKind = 1
	SourceFilterRule RuleSourceKind = 2
	SourceParental   RuleSourceKind = 3
)

// PackProvenance packs (kind, id) into a pointer-free uint32 (4 bits kind + 28 bits ID).
func PackProvenance(kind RuleSourceKind, id int64) uint32 {
	if id < 0 {
		id = 0
	}
	return (uint32(kind&0x0F) << 28) | (uint32(id) & 0x0FFFFFFF)
}

// UnpackProvenance decodes a packed provenance uint32 into (sourceLabel, id).
func UnpackProvenance(meta uint32) (source string, id int64) {
	kind := RuleSourceKind(meta >> 28)
	id = int64(meta & 0x0FFFFFFF)
	switch kind {
	case SourceBlocklist:
		return "list", id
	case SourceFilterRule:
		return "rule", id
	case SourceParental:
		return "parental", id
	default:
		return "", 0
	}
}

type DomainSet struct {
	slots []hash128
	meta  []uint32 // lazily allocated parallel provenance array (4B/slot, pointer-free)
	mask  uint64
	count int
}

// NewDomainSet allocates a DomainSet sized for expectedCount domains at <= 70% load factor.
func NewDomainSet(expectedCount int) *DomainSet {
	capacity := 16
	target := int(float64(expectedCount)/0.68) + 1
	for capacity < target {
		capacity <<= 1
	}
	return &DomainSet{
		slots: make([]hash128, capacity),
		mask:  uint64(capacity - 1),
	}
}

// Add inserts a normalized domain (without leading/trailing dot) into the set.
func (s *DomainSet) Add(domain string) {
	s.AddWithMeta(domain, 0)
}

// AddWithMeta inserts a normalized domain together with a compact 32-bit provenance tag.
func (s *DomainSet) AddWithMeta(domain string, meta uint32) {
	if len(domain) == 0 {
		return
	}
	// Trim optional trailing dot or leading wildcard "*."
	if domain[len(domain)-1] == '.' {
		domain = domain[:len(domain)-1]
	}
	if len(domain) >= 2 && domain[0] == '*' && domain[1] == '.' {
		domain = domain[2:]
	}
	if len(domain) == 0 {
		return
	}
	if (s.count+1)*10 >= len(s.slots)*7 {
		s.grow()
	}
	if meta != 0 && s.meta == nil {
		s.meta = make([]uint32, len(s.slots))
	}
	k := hashDomainReversed(domain)
	if s.insertHash(k, meta) {
		s.count++
	}
}

func (s *DomainSet) insertHash(k hash128, meta uint32) bool {
	if k.h1 == 0 && k.h2 == 0 {
		k.h1 = 1
	}
	idx := k.h1 & s.mask
	for {
		cur := s.slots[idx]
		if cur.h1 == 0 && cur.h2 == 0 {
			s.slots[idx] = k
			if s.meta != nil {
				s.meta[idx] = meta
			}
			return true
		}
		if cur == k {
			// Keep first non-zero provenance, or fill if previously unset.
			if s.meta != nil && s.meta[idx] == 0 && meta != 0 {
				s.meta[idx] = meta
			}
			return false
		}
		idx = (idx + 1) & s.mask
	}
}

func (s *DomainSet) grow() {
	newCap := len(s.slots) * 2
	if newCap < 16 {
		newCap = 16
	}
	next := DomainSet{
		slots: make([]hash128, newCap),
		mask:  uint64(newCap - 1),
	}
	if s.meta != nil {
		next.meta = make([]uint32, newCap)
	}
	for i, cur := range s.slots {
		if cur.h1 != 0 || cur.h2 != 0 {
			var m uint32
			if s.meta != nil {
				m = s.meta[i]
			}
			next.insertHash(cur, m)
		}
	}
	next.count = s.count
	*s = next
}

func (s *DomainSet) containsHash(k hash128) bool {
	ok, _ := s.lookupHash(k)
	return ok
}

func (s *DomainSet) lookupHash(k hash128) (bool, uint32) {
	if len(s.slots) == 0 {
		return false, 0
	}
	if k.h1 == 0 && k.h2 == 0 {
		k.h1 = 1
	}
	idx := k.h1 & s.mask
	for {
		cur := s.slots[idx]
		if cur.h1 == 0 && cur.h2 == 0 {
			return false, 0
		}
		if cur == k {
			if s.meta != nil {
				return true, s.meta[idx]
			}
			return true, 0
		}
		idx = (idx + 1) & s.mask
	}
}

// MatchSuffix checks whether domain OR any parent suffix of domain is present in the set.
// Complexity: O(number of labels) with 0 heap allocations.
func (s *DomainSet) MatchSuffix(domain string) (matched bool, matchedDomain string) {
	ok, m, _ := s.MatchSuffixMeta(domain)
	return ok, m
}

// MatchSuffixMeta checks whether domain OR any parent suffix is present and returns its packed provenance.
// Complexity: O(number of labels) with 0 heap allocations.
func (s *DomainSet) MatchSuffixMeta(domain string) (matched bool, matchedDomain string, meta uint32) {
	if s == nil || s.count == 0 || len(domain) == 0 {
		return false, "", 0
	}
	end := len(domain)
	if domain[end-1] == '.' {
		end--
	}
	if end == 0 {
		return false, "", 0
	}

	const (
		offset1 = 14695981039346656037
		prime1  = 1099511628211
		offset2 = 0x9e3779b97f4a7c15
		prime2  = 0xbf58476d1ce4e5b9
	)
	var h1 uint64 = offset1
	var h2 uint64 = offset2

	// Walk labels from right to left (TLD first), matching exact reversed-label trie semantics.
	labelEnd := end
	for i := end - 1; i >= -1; i-- {
		if i == -1 || domain[i] == '.' {
			labelStart := i + 1
			// Hash this label left-to-right (lowercased)
			for j := labelStart; j < labelEnd; j++ {
				ch := domain[j]
				if ch >= 'A' && ch <= 'Z' {
					ch += 'a' - 'A'
				}
				h1 ^= uint64(ch)
				h1 *= prime1
				h2 ^= uint64(ch)
				h2 *= prime2
			}
			// Label separator
			h1 ^= uint64('.')
			h1 *= prime1
			h2 ^= uint64('.')
			h2 *= prime2

			if ok, m := s.lookupHash(hash128{h1: h1, h2: h2}); ok {
				return true, domain[labelStart:end], m
			}
			labelEnd = i
		}
	}
	return false, "", 0
}

// MatchExact checks only the exact domain without walking parent labels.
func (s *DomainSet) MatchExact(domain string) bool {
	ok, _ := s.MatchExactMeta(domain)
	return ok
}

// MatchExactMeta checks exact domain membership and returns its packed provenance.
func (s *DomainSet) MatchExactMeta(domain string) (bool, uint32) {
	if s == nil || s.count == 0 || len(domain) == 0 {
		return false, 0
	}
	if domain[len(domain)-1] == '.' {
		domain = domain[:len(domain)-1]
	}
	if len(domain) == 0 {
		return false, 0
	}
	return s.lookupHash(hashDomainReversed(domain))
}

// MatchSuffixBytes checks whether domain or any parent suffix is in the set without allocating.
func (s *DomainSet) MatchSuffixBytes(domain []byte) bool {
	if s == nil || s.count == 0 || len(domain) == 0 {
		return false
	}
	end := len(domain)
	if domain[end-1] == '.' {
		end--
	}
	if end == 0 {
		return false
	}
	const (
		offset1 = 14695981039346656037
		prime1  = 1099511628211
		offset2 = 0x9e3779b97f4a7c15
		prime2  = 0xbf58476d1ce4e5b9
	)
	var h1 uint64 = offset1
	var h2 uint64 = offset2

	labelEnd := end
	for i := end - 1; i >= -1; i-- {
		if i == -1 || domain[i] == '.' {
			for j := i + 1; j < labelEnd; j++ {
				ch := domain[j]
				if ch >= 'A' && ch <= 'Z' {
					ch += 'a' - 'A'
				}
				h1 ^= uint64(ch)
				h1 *= prime1
				h2 ^= uint64(ch)
				h2 *= prime2
			}
			h1 ^= uint64('.')
			h1 *= prime1
			h2 ^= uint64('.')
			h2 *= prime2
			if s.containsHash(hash128{h1: h1, h2: h2}) {
				return true
			}
			labelEnd = i
		}
	}
	return false
}

// MatchExactBytes checks exact domain membership on a byte slice without allocating.
func (s *DomainSet) MatchExactBytes(domain []byte) bool {
	if s == nil || s.count == 0 || len(domain) == 0 {
		return false
	}
	end := len(domain)
	if domain[end-1] == '.' {
		end--
	}
	if end == 0 {
		return false
	}
	const (
		offset1 = 14695981039346656037
		prime1  = 1099511628211
		offset2 = 0x9e3779b97f4a7c15
		prime2  = 0xbf58476d1ce4e5b9
	)
	var h1 uint64 = offset1
	var h2 uint64 = offset2
	labelEnd := end
	for i := end - 1; i >= -1; i-- {
		if i == -1 || domain[i] == '.' {
			for j := i + 1; j < labelEnd; j++ {
				ch := domain[j]
				if ch >= 'A' && ch <= 'Z' {
					ch += 'a' - 'A'
				}
				h1 ^= uint64(ch)
				h1 *= prime1
				h2 ^= uint64(ch)
				h2 *= prime2
			}
			h1 ^= uint64('.')
			h1 *= prime1
			h2 ^= uint64('.')
			h2 *= prime2
			labelEnd = i
		}
	}
	return s.containsHash(hash128{h1: h1, h2: h2})
}

// Len returns the number of unique domains stored.
func (s *DomainSet) Len() int {
	if s == nil {
		return 0
	}
	return s.count
}

// MemoryBytes returns the exact backing array footprint in bytes.
func (s *DomainSet) MemoryBytes() int64 {
	if s == nil {
		return 0
	}
	return int64(len(s.slots))*16 + int64(len(s.meta))*4
}

// hashDomainReversed hashes labels right-to-left so it matches MatchSuffix's incremental state.
func hashDomainReversed(domain string) hash128 {
	const (
		offset1 = 14695981039346656037
		prime1  = 1099511628211
		offset2 = 0x9e3779b97f4a7c15
		prime2  = 0xbf58476d1ce4e5b9
	)
	var h1 uint64 = offset1
	var h2 uint64 = offset2

	end := len(domain)
	labelEnd := end
	for i := end - 1; i >= -1; i-- {
		if i == -1 || domain[i] == '.' {
			for j := i + 1; j < labelEnd; j++ {
				ch := domain[j]
				if ch >= 'A' && ch <= 'Z' {
					ch += 'a' - 'A'
				}
				h1 ^= uint64(ch)
				h1 *= prime1
				h2 ^= uint64(ch)
				h2 *= prime2
			}
			h1 ^= uint64('.')
			h1 *= prime1
			h2 ^= uint64('.')
			h2 *= prime2
			labelEnd = i
		}
	}
	return hash128{h1: h1, h2: h2}
}
