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

const (
	wsOutboundBufSize = 128
	wsWriteTimeout    = 5 * time.Second
	wsPingInterval    = 25 * time.Second
	wsPingTimeout     = 10 * time.Second
)

type wsEnvelope struct {
	Type string `json:"type"` // "query" or "summary"
	Data any    `json:"data"`
}

// handleWebSocket streams realtime query events and 1-second stats summaries over WebSocket.
// Each client gets its own buffered outbound channel, dedicated writer goroutine with write
// deadlines, and ping/pong keepalive so slow clients or filter reloads never block or drop healthy sockets.
func (s *Server) handleWebSocket(w http.ResponseWriter, r *http.Request) {
	if _, err := s.authenticateRequest(r); err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	// Clear any inherited server write deadline before WebSocket upgrade.
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true, // CORS origin checked by API layer / token auth
	})
	if err != nil {
		return
	}
	defer conn.Close(websocket.StatusNormalClosure, "")

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	// Drain client frames so close frames & pongs are processed cleanly.
	go func() {
		defer cancel()
		for {
			if _, _, err := conn.Read(ctx); err != nil {
				return
			}
		}
	}()

	// Dedicated per-client buffered channel & single writer goroutine.
	outCh := make(chan wsEnvelope, wsOutboundBufSize)
	enqueue := func(env wsEnvelope) bool {
		select {
		case outCh <- env:
			return true
		default:
			// Slow client: drop oldest queued query event to keep summary & live frames fresh.
			select {
			case <-outCh:
			default:
			}
			select {
			case outCh <- env:
				return true
			default:
				return false
			}
		}
	}

	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		defer cancel()
		pingTicker := time.NewTicker(wsPingInterval)
		defer pingTicker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case env := <-outCh:
				writeCtx, wCancel := context.WithTimeout(ctx, wsWriteTimeout)
				err := wsjson.Write(writeCtx, conn, env)
				wCancel()
				if err != nil {
					return
				}
			case <-pingTicker.C:
				pingCtx, pCancel := context.WithTimeout(ctx, wsPingTimeout)
				err := conn.Ping(pingCtx)
				pCancel()
				if err != nil {
					return
				}
			}
		}
	}()

	buildSummary := func() wsEnvelope {
		return wsEnvelope{
			Type: "summary",
			Data: map[string]any{
				"summary":      s.deps.Stats.Summary(),
				"cache":        s.deps.Cache.Stats(),
				"upstreams":    s.deps.Resolver.UpstreamStats(),
				"recursive":    s.deps.Resolver.RecursiveStats(),
				"filter_rules": s.deps.Filter.RuleCount(),
				"zones":        s.deps.Authority.ZoneCount(),
			},
		}
	}

	sub, unsub := s.deps.Stats.Subscribe()
	defer unsub()

	// Send immediate initial summary snapshot upon connect.
	enqueue(buildSummary())

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			<-writerDone
			return
		case ev := <-sub:
			enqueue(wsEnvelope{Type: "query", Data: ev})
		case <-ticker.C:
			enqueue(buildSummary())
		}
	}
}

// handleSSE provides a Server-Sent Events (text/event-stream) fallback for environments blocking WebSockets.
func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request) {
	if _, err := s.authenticateRequest(r); err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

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
