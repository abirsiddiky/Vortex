package authority

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"strings"

	"github.com/miekg/dns"
)

type loadedTSIGKey struct {
	name      string // canonical lowercased FQDN
	algorithm string // canonical lowercased FQDN (e.g. "hmac-sha256.")
	secret    []byte
}

// EngineTSIGProvider implements github.com/miekg/dns.TsigProvider backed by the Engine's
// lock-free atomic snapshot, adding RFC 8945 §5.3 truncation verification and algorithm pinning.
type EngineTSIGProvider struct {
	engine *Engine
}

// TSIGProvider returns a dynamic dns.TsigProvider that reads hot-reloaded TSIG keys from the Engine.
func (e *Engine) TSIGProvider() dns.TsigProvider {
	return &EngineTSIGProvider{engine: e}
}

// Generate computes the RFC 8945 HMAC signature for msg using the stored key for t.Hdr.Name.
// Honors RFC 8945 §5.3 truncation if t.MACSize requests a valid truncated MAC length (>= max(10, L/2)).
func (p *EngineTSIGProvider) Generate(msg []byte, t *dns.TSIG) ([]byte, error) {
	if t == nil {
		return nil, dns.ErrKeyAlg
	}
	key, err := p.lookupKey(t.Hdr.Name, t.Algorithm)
	if err != nil {
		return nil, err
	}
	mac, err := computeTSIGHMAC(key.algorithm, key.secret, msg)
	if err != nil {
		return nil, err
	}
	// RFC 8945 §5.3: allow caller-requested truncation within [max(10, L/2), L].
	if t.MACSize > 0 && int(t.MACSize) < len(mac) {
		minLen := tsigMinTruncatedLen(len(mac))
		if int(t.MACSize) < minLen {
			return nil, dns.ErrSig
		}
		mac = mac[:t.MACSize]
	}
	return mac, nil
}

// Verify validates t.MAC against msg in constant time, enforcing algorithm pinning
// and RFC 8945 §5.3.1 truncated-MAC minimum length (>= max(10, L/2) and <= L).
func (p *EngineTSIGProvider) Verify(msg []byte, t *dns.TSIG) error {
	if t == nil {
		return dns.ErrSig
	}
	key, err := p.lookupKey(t.Hdr.Name, t.Algorithm)
	if err != nil {
		return err
	}
	expected, err := computeTSIGHMAC(key.algorithm, key.secret, msg)
	if err != nil {
		return err
	}
	got, err := hex.DecodeString(t.MAC)
	if err != nil {
		return dns.ErrSig
	}
	minLen := tsigMinTruncatedLen(len(expected))
	if len(got) < minLen || len(got) > len(expected) {
		return dns.ErrSig
	}
	if !hmac.Equal(got, expected[:len(got)]) {
		return dns.ErrSig
	}
	return nil
}

func (p *EngineTSIGProvider) lookupKey(name, algorithm string) (loadedTSIGKey, error) {
	s := p.engine.snap.Load()
	if s == nil || len(s.tsigKeys) == 0 {
		return loadedTSIGKey{}, dns.ErrSecret
	}
	normName := strings.ToLower(dns.Fqdn(name))
	key, ok := s.tsigKeys[normName]
	if !ok {
		return loadedTSIGKey{}, dns.ErrSecret
	}
	normAlg, err := NormalizeTSIGAlgorithm(algorithm)
	if err != nil {
		return loadedTSIGKey{}, dns.ErrKeyAlg
	}
	if key.algorithm != "" && key.algorithm != normAlg {
		return loadedTSIGKey{}, dns.ErrKeyAlg
	}
	return key, nil
}

// tsigMinTruncatedLen returns RFC 8945 §5.3.1 minimum acceptable MAC length: max(10, L/2).
func tsigMinTruncatedLen(fullLen int) int {
	half := fullLen / 2
	if half < 10 {
		return 10
	}
	return half
}

// NormalizeTSIGAlgorithm validates and canonicalizes an RFC 8945 HMAC algorithm name.
func NormalizeTSIGAlgorithm(alg string) (string, error) {
	a := strings.ToLower(strings.TrimSpace(alg))
	if a == "" {
		return dns.HmacSHA256, nil
	}
	if !strings.HasSuffix(a, ".") {
		a += "."
	}
	switch a {
	case dns.HmacSHA1, dns.HmacSHA224, dns.HmacSHA256, dns.HmacSHA384, dns.HmacSHA512:
		return a, nil
	default:
		return "", fmt.Errorf("unsupported TSIG algorithm %q", alg)
	}
}

func decodeTSIGSecret(b64 string) ([]byte, error) {
	s := strings.TrimSpace(b64)
	if s == "" {
		return nil, errors.New("empty TSIG secret")
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("invalid base64 TSIG secret: %w", err)
	}
	if len(raw) == 0 {
		return nil, errors.New("empty decoded TSIG secret")
	}
	return raw, nil
}

func computeTSIGHMAC(alg string, secret, msg []byte) ([]byte, error) {
	var fn func() hash.Hash
	switch alg {
	case dns.HmacSHA1:
		fn = sha1.New
	case dns.HmacSHA224:
		fn = sha256.New224
	case dns.HmacSHA256:
		fn = sha256.New
	case dns.HmacSHA384:
		fn = sha512.New384
	case dns.HmacSHA512:
		fn = sha512.New
	default:
		return nil, dns.ErrKeyAlg
	}
	h := hmac.New(fn, secret)
	_, _ = h.Write(msg)
	return h.Sum(nil), nil
}
