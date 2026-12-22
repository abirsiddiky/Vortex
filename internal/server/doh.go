package server

import (
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// DoHHandler implements RFC 8484 DNS-over-HTTPS (POST application/dns-message and GET ?dns=...)
// directly over the zero-alloc wire pipeline.
func (s *Server) DoHHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var wire []byte
		var err error

		switch r.Method {
		case http.MethodPost:
			if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/dns-message") {
				http.Error(w, "unsupported content-type", http.StatusUnsupportedMediaType)
				return
			}
			wire, err = io.ReadAll(io.LimitReader(r.Body, 65536))
			if err != nil {
				http.Error(w, "failed reading body", http.StatusBadRequest)
				return
			}
		case http.MethodGet:
			param := r.URL.Query().Get("dns")
			if param == "" {
				http.Error(w, "missing dns query parameter", http.StatusBadRequest)
				return
			}
			wire, err = base64.RawURLEncoding.DecodeString(param)
			if err != nil {
				http.Error(w, "invalid base64url dns parameter", http.StatusBadRequest)
				return
			}
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		if len(wire) < 12 {
			http.Error(w, "malformed DNS wire message", http.StatusBadRequest)
			return
		}

		clientIP := parseHTTPClientIP(r)
		clientID, err := ExtractDoHClientID(r, s.cfg.DoH.Path, s.cfg.ServerName)
		if err != nil {
			http.Error(w, "invalid client ID", http.StatusBadRequest)
			return
		}
		bufPtr := bufPool.Get().(*[]byte)
		defer bufPool.Put(bufPtr)

		packed, ok := s.pipeline.ProcessWireForClient(r.Context(), wire, clientIP, clientID, "doh", *bufPtr)
		if !ok {
			http.Error(w, "malformed DNS wire message", http.StatusBadRequest)
			return
		}

		w.Header().Set("Content-Type", "application/dns-message")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(packed)
	})
}

func parseHTTPClientIP(r *http.Request) netip.Addr {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		first := strings.TrimSpace(strings.Split(xff, ",")[0])
		if a, err := netip.ParseAddr(first); err == nil {
			return a.Unmap()
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap()
	}
	return netip.Addr{}
}
