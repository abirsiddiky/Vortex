package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/vortex-dns/vortex/internal/store"
	"golang.org/x/crypto/bcrypt"
)

const maxTrackedLoginIPs = 10000

type loginAttemptState struct {
	failures    int
	windowStart time.Time
	lockedUntil time.Time
}

// loginRateLimiter enforces per-IP brute-force protection on POST /api/v1/auth/login.
type loginRateLimiter struct {
	mu          sync.Mutex
	maxFailures int
	window      time.Duration
	lockout     time.Duration
	clients     map[string]*loginAttemptState
}

func newLoginRateLimiter(maxFailures int, window, lockout time.Duration) *loginRateLimiter {
	if maxFailures <= 0 {
		maxFailures = 5
	}
	if window <= 0 {
		window = 5 * time.Minute
	}
	if lockout <= 0 {
		lockout = 5 * time.Minute
	}
	return &loginRateLimiter{
		maxFailures: maxFailures,
		window:      window,
		lockout:     lockout,
		clients:     make(map[string]*loginAttemptState, 64),
	}
}

func (l *loginRateLimiter) Allow(ip string, now time.Time) (bool, time.Duration) {
	if l == nil || ip == "" {
		return true, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	st, ok := l.clients[ip]
	if !ok {
		return true, 0
	}
	if now.Before(st.lockedUntil) {
		return false, st.lockedUntil.Sub(now)
	}
	if now.Sub(st.windowStart) > l.window {
		delete(l.clients, ip)
	}
	return true, 0
}

func (l *loginRateLimiter) RecordFailure(ip string, now time.Time) {
	if l == nil || ip == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.clients) >= maxTrackedLoginIPs {
		for k, v := range l.clients {
			if now.After(v.lockedUntil) && now.Sub(v.windowStart) > l.window {
				delete(l.clients, k)
			}
		}
		if len(l.clients) >= maxTrackedLoginIPs {
			clear(l.clients)
		}
	}
	st, ok := l.clients[ip]
	if !ok || now.Sub(st.windowStart) > l.window {
		st = &loginAttemptState{windowStart: now}
		l.clients[ip] = st
	}
	st.failures++
	if st.failures >= l.maxFailures {
		st.lockedUntil = now.Add(l.lockout)
	}
}

func (l *loginRateLimiter) RecordSuccess(ip string) {
	if l == nil || ip == "" {
		return
	}
	l.mu.Lock()
	delete(l.clients, ip)
	l.mu.Unlock()
}

func extractRemoteIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		if first := strings.TrimSpace(strings.Split(xff, ",")[0]); first != "" {
			return first
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

type ctxKey string

const ctxKeyClaims ctxKey = "vortex_claims"

// AuthClaims holds authenticated principal identity extracted from JWT or API token.
type AuthClaims struct {
	Username string `json:"username"`
	Role     string `json:"role"`
	jwt.RegisteredClaims
}

// HashPassword hashes a plaintext password with bcrypt.
func HashPassword(password string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	return string(b), err
}

// CheckPassword compares a bcrypt hash against a plaintext candidate.
func CheckPassword(hash, password string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

// HashToken hashes an API bearer token using SHA-256 for storage lookup.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// GenerateAPIToken generates a cryptographically random vtx_ API token and its SHA-256 hash.
func GenerateAPIToken() (raw, prefix, hash string, err error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", "", "", err
	}
	raw = "vtx_" + hex.EncodeToString(b)
	return raw, raw[:12], HashToken(raw), nil
}

// EnsureDefaultAdmin bootstraps an admin account if no users exist yet.
func (s *Server) EnsureDefaultAdmin(ctx context.Context) error {
	users, err := s.deps.Store.ListUsers(ctx)
	if err != nil {
		return err
	}
	if len(users) > 0 {
		return nil
	}
	user := s.deps.Config.API.DefaultAdminUser
	if user == "" {
		user = "admin"
	}
	pass := s.deps.Config.API.DefaultAdminPassword
	if pass == "" {
		pass = "vortex-change-me"
	}
	hash, err := HashPassword(pass)
	if err != nil {
		return err
	}
	return s.deps.Store.CreateUser(ctx, &store.User{
		Username:     user,
		PasswordHash: hash,
		Role:         "admin",
	})
}

func (s *Server) signJWT(username, role string) (string, time.Time, error) {
	ttl := s.deps.Config.API.JWTTTL.Duration
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	exp := time.Now().UTC().Add(ttl)
	claims := AuthClaims{
		Username: username,
		Role:     role,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "vortex-dns",
			Subject:   username,
			IssuedAt:  jwt.NewNumericDate(time.Now().UTC()),
			ExpiresAt: jwt.NewNumericDate(exp),
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := tok.SignedString([]byte(s.deps.Config.API.JWTSecret))
	return signed, exp, err
}

func (s *Server) authenticateRequest(r *http.Request) (*AuthClaims, error) {
	token := ""
	authz := r.Header.Get("Authorization")
	if strings.HasPrefix(authz, "Bearer ") {
		token = strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
	} else if qTok := r.URL.Query().Get("token"); qTok != "" {
		// Supported for WebSocket and EventSource (SSE) connections from browsers.
		token = qTok
	}
	if token == "" {
		return nil, errors.New("missing bearer token")
	}

	// 1. Long-lived API token (prefix vtx_)
	if strings.HasPrefix(token, "vtx_") {
		tokRecord, err := s.deps.Store.GetAPITokenByHash(r.Context(), HashToken(token))
		if err != nil {
			return nil, errors.New("invalid api token")
		}
		if tokRecord.ExpiresAt != nil && time.Now().UTC().After(*tokRecord.ExpiresAt) {
			return nil, errors.New("api token expired")
		}
		go func(id int64) {
			_ = s.deps.Store.TouchAPIToken(context.Background(), id, time.Now().UTC())
		}(tokRecord.ID)
		return &AuthClaims{Username: "token:" + tokRecord.Name, Role: tokRecord.Role}, nil
	}

	// 2. Signed JWT
	parsed, err := jwt.ParseWithClaims(token, &AuthClaims{}, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("unexpected signing method")
		}
		return []byte(s.deps.Config.API.JWTSecret), nil
	})
	if err != nil || !parsed.Valid {
		return nil, errors.New("invalid or expired jwt")
	}
	claims, ok := parsed.Claims.(*AuthClaims)
	if !ok {
		return nil, errors.New("invalid claims")
	}
	return claims, nil
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		claims, err := s.authenticateRequest(r)
		if err != nil {
			writeError(w, http.StatusUnauthorized, err.Error())
			return
		}
		ctx := context.WithValue(r.Context(), ctxKeyClaims, claims)
		next(w, r.WithContext(ctx))
	}
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		claims, _ := r.Context().Value(ctxKeyClaims).(*AuthClaims)
		if claims == nil || claims.Role != "admin" {
			writeError(w, http.StatusForbidden, "admin privileges required")
			return
		}
		next(w, r)
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	clientIP := extractRemoteIP(r)
	now := time.Now().UTC()
	if allowed, retryAfter := s.loginLimiter.Allow(clientIP, now); !allowed {
		sec := int(retryAfter.Seconds()) + 1
		w.Header().Set("Retry-After", strconv.Itoa(sec))
		writeError(w, http.StatusTooManyRequests, "too many failed login attempts; try again later")
		return
	}

	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	u, err := s.deps.Store.GetUserByUsername(r.Context(), body.Username)
	if err != nil || !CheckPassword(u.PasswordHash, body.Password) {
		s.loginLimiter.RecordFailure(clientIP, now)
		writeError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}
	s.loginLimiter.RecordSuccess(clientIP)
	tok, exp, err := s.signJWT(u.Username, u.Role)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed signing token")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"token":      tok,
		"expires_at": exp,
		"user": map[string]any{
			"id":       u.ID,
			"username": u.Username,
			"role":     u.Role,
		},
	})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	claims, _ := r.Context().Value(ctxKeyClaims).(*AuthClaims)
	writeJSON(w, http.StatusOK, map[string]any{
		"username": claims.Username,
		"role":     claims.Role,
	})
}

func (s *Server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	claims, _ := r.Context().Value(ctxKeyClaims).(*AuthClaims)
	if claims == nil || strings.HasPrefix(claims.Username, "token:") {
		writeError(w, http.StatusBadRequest, "only interactive JWT sessions can be refreshed")
		return
	}
	tok, exp, err := s.signJWT(claims.Username, claims.Role)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed signing token")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"token":      tok,
		"expires_at": exp,
		"user": map[string]any{
			"username": claims.Username,
			"role":     claims.Role,
		},
	})
}
