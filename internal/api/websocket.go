package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"nhooyr.io/websocket"
	"nhooyr.io/websocket/wsjson"
)

type wsEnvelope struct {
	Type string `json:"type"` // "query" or "summary"
	Data any    `json:"data"`
}

// handleWebSocket streams realtime query events and 1-second stats summaries over WebSocket.
func (s *Server) handleWebSocket(w http.ResponseWriter, r *http.Request) {
	if _, err := s.authenticateRequest(r); err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true, // CORS origin checked by API layer / token auth
	})
	if err != nil {
		return
	}
	defer conn.Close(websocket.StatusNormalClosure, "")

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	// Drain client frames so close frames & pings are processed cleanly.
	go func() {
		defer cancel()
		for {
			if _, _, err := conn.Read(ctx); err != nil {
				return
			}
		}
	}()

	sub, unsub := s.deps.Stats.Subscribe()
	defer unsub()

	sendSummary := func() error {
		writeCtx, wCancel := context.WithTimeout(ctx, 3*time.Second)
		defer wCancel()
		return wsjson.Write(writeCtx, conn, wsEnvelope{
			Type: "summary",
			Data: map[string]any{
				"summary":      s.deps.Stats.Summary(),
				"cache":        s.deps.Cache.Stats(),
				"upstreams":    s.deps.Resolver.UpstreamStats(),
				"recursive":    s.deps.Resolver.RecursiveStats(),
				"filter_rules": s.deps.Filter.RuleCount(),
				"zones":        s.deps.Authority.ZoneCount(),
			},
		})
	}

	// Send immediate initial summary snapshot upon connect.
	if err := sendSummary(); err != nil {
		return
	}

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-sub:
			writeCtx, wCancel := context.WithTimeout(ctx, 2*time.Second)
			err := wsjson.Write(writeCtx, conn, wsEnvelope{Type: "query", Data: ev})
			wCancel()
			if err != nil {
				return
			}
		case <-ticker.C:
			if err := sendSummary(); err != nil {
				return
			}
		}
	}
}

// handleSSE provides a Server-Sent Events (text/event-stream) fallback for environments blocking WebSockets.
func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request) {
	if _, err := s.authenticateRequest(r); err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	sub, unsub := s.deps.Stats.Subscribe()
	defer unsub()

	writeEvent := func(eventName string, payload any) {
		b, err := json.Marshal(payload)
		if err != nil {
			return
		}
		_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", eventName, string(b))
		flusher.Flush()
	}

	writeEvent("summary", s.deps.Stats.Summary())

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case ev := <-sub:
			writeEvent("query", ev)
		case <-ticker.C:
			writeEvent("summary", s.deps.Stats.Summary())
		}
	}
}
