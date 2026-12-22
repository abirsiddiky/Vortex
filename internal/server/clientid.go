package server

import (
	"errors"
	"net"
	"net/http"
	"strings"
)

// ErrInvalidClientID is returned when a DoH path includes a malformed ClientID segment.
var ErrInvalidClientID = errors.New("invalid client ID")

// NormalizeClientID validates and lowercases an RFC-safe DNS label ClientID
// (1..63 ASCII chars of [a-z0-9-], no leading or trailing hyphen).
func NormalizeClientID(raw string) (string, bool) {
	if len(raw) == 0 || len(raw) > 63 {
		return "", false
	}
	if raw[0] == '-' || raw[len(raw)-1] == '-' {
		return "", false
	}
	hasUpper := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-':
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		default:
			return "", false
		}
	}
	if hasUpper {
		return strings.ToLower(raw), true
	}
	return raw, true
}

// ExtractSNIClientID extracts a single immediate subdomain label from sni relative to baseServerName.
// Example: sni="laptop-1.dns.example.com", baseServerName="dns.example.com" -> "laptop-1".
func ExtractSNIClientID(sni, baseServerName string) string {
	base := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(baseServerName)), ".")
	if base == "" {
		return ""
	}
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(sni)), ".")
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	suffix := "." + base
	if !strings.HasSuffix(host, suffix) {
		return ""
	}
	label := strings.TrimSuffix(host, suffix)
	if strings.Contains(label, ".") {
		return "" // require strictly one immediate subdomain label
	}
	if id, ok := NormalizeClientID(label); ok {
		return id
	}
	return ""
}

// ExtractDoHClientID extracts an optional ClientID from either:
//  1. The URL path suffix: /dns-query/{ClientID} (takes priority), or
//  2. The Host / TLS SNI immediate subdomain when serverName is configured.
//
// Returns ("", nil) when no ClientID is present, or ("", ErrInvalidClientID) when a
// path suffix is present but malformed (e.g., invalid characters or extra path segments).
func ExtractDoHClientID(r *http.Request, basePath, serverName string) (string, error) {
	if basePath == "" {
		basePath = "/dns-query"
	}
	base := strings.TrimRight(basePath, "/")
	p := r.URL.Path

	if strings.HasPrefix(p, base+"/") {
		tail := strings.TrimPrefix(p, base+"/")
		tail = strings.TrimSuffix(tail, "/")
		if tail != "" {
			if strings.Contains(tail, "/") {
				return "", ErrInvalidClientID
			}
			id, ok := NormalizeClientID(tail)
			if !ok {
				return "", ErrInvalidClientID
			}
			return id, nil
		}
	}

	if serverName != "" {
		if r.TLS != nil && r.TLS.ServerName != "" {
			if id := ExtractSNIClientID(r.TLS.ServerName, serverName); id != "" {
				return id, nil
			}
		}
		if r.Host != "" {
			if id := ExtractSNIClientID(r.Host, serverName); id != "" {
				return id, nil
			}
		}
	}
	return "", nil
}
