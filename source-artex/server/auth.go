package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

const (
	jwtKeyFilename = "jwt.key"
	authPassKey    = "auth.password_hash"
	defaultJWTTTL  = 24 * time.Hour
	keyChars       = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

	// Default floor remains 8 for backward compatibility; override higher via ARTEX_MIN_PASSWORD_LEN.
	minPasswordRunes = 8
	maxPasswordBytes = 72

	defaultLoginMaxAttempts = 5
	loginAttemptWindow      = 5 * time.Minute
)

func configuredMinPasswordRunes() int {
	if raw := strings.TrimSpace(os.Getenv("ARTEX_MIN_PASSWORD_LEN")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= minPasswordRunes && n <= maxPasswordBytes {
			return n
		}
	}
	return minPasswordRunes
}

func configuredJWTTTL() time.Duration {
	if raw := strings.TrimSpace(os.Getenv("ARTEX_JWT_TTL_HOURS")); raw != "" {
		if h, err := strconv.Atoi(raw); err == nil && h >= 1 && h <= 720 {
			return time.Duration(h) * time.Hour
		}
	}
	return defaultJWTTTL
}

func configuredLoginMaxAttempts() int {
	if raw := strings.TrimSpace(os.Getenv("ARTEX_LOGIN_MAX_ATTEMPTS")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 1 && n <= 100 {
			return n
		}
	}
	return defaultLoginMaxAttempts
}

// errDataSourceUnavailable 是密码相关读操作失败时统一的回复。这些 handler 绝不能
// 把"读不到"当成"没有设置"：authInit 曾因此在数据库报错时放行，让未认证请求覆盖
// 掉已有的管理员密码。
const errDataSourceUnavailable = "Data source temporarily unavailable. Please try again later."

// validatePassword 返回空串表示通过，否则返回可直接展示给用户的中文原因。
func validatePassword(pw string) string {
	minLen := configuredMinPasswordRunes()
	if utf8.RuneCountInString(pw) < minLen {
		return fmt.Sprintf("Password must be at least %d characters long.", minLen)
	}
	if len(pw) > maxPasswordBytes {
		return fmt.Sprintf("Password must not exceed %d bytes.", maxPasswordBytes)
	}
	return ""
}

type loginRateLimiter struct {
	mu       sync.Mutex
	attempts map[string][]time.Time
}

var defaultLoginLimiter = &loginRateLimiter{attempts: map[string][]time.Time{}}

func (l *loginRateLimiter) allow(key string, now time.Time, maxAttempts int, window time.Duration) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := now.Add(-window)
	kept := l.attempts[key][:0]
	for _, ts := range l.attempts[key] {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) == 0 {
		delete(l.attempts, key)
	} else {
		l.attempts[key] = kept
	}
	if len(kept) >= maxAttempts {
		retry := kept[0].Add(window).Sub(now)
		if retry < time.Second {
			retry = time.Second
		}
		return false, retry
	}
	return true, 0
}

func (l *loginRateLimiter) recordFailure(key string, now time.Time) {
	l.mu.Lock()
	l.attempts[key] = append(l.attempts[key], now)
	l.mu.Unlock()
}

func (l *loginRateLimiter) reset(key string) {
	l.mu.Lock()
	delete(l.attempts, key)
	l.mu.Unlock()
}

func clientIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr)); err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

var (
	revokedMu     sync.Mutex
	revokedTokens = map[string]time.Time{}
)

func revokeToken(jti string, exp time.Time) {
	if jti == "" {
		return
	}
	now := time.Now()
	revokedMu.Lock()
	for k, v := range revokedTokens {
		if v.Before(now) {
			delete(revokedTokens, k)
		}
	}
	revokedTokens[jti] = exp
	revokedMu.Unlock()
}

func isTokenRevoked(jti string) bool {
	if jti == "" {
		return false
	}
	revokedMu.Lock()
	exp, found := revokedTokens[jti]
	if found && exp.Before(time.Now()) {
		delete(revokedTokens, jti)
		found = false
	}
	revokedMu.Unlock()
	return found
}

// loadOrCreateJWTKey reads the 32-byte signing key from keyDir/jwt.key. keyDir is
// the project base dir (next to the executable), NOT the browsable workspace root
// (dataDir) — the signing key must never be listable/downloadable via the file
// manager. Legacy installs kept it at dataDir/jwt.key; if present there and not yet
// at the new location, it is migrated (key preserved, so sessions stay valid) and
// the old file removed so it disappears from the workspace. On first run a random
// key is generated and persisted.
func loadOrCreateJWTKey(keyDir, dataDir string) ([]byte, error) {
	path := filepath.Join(keyDir, jwtKeyFilename)
	// one-time migration out of the old in-workspace location.
	if legacy := filepath.Join(dataDir, jwtKeyFilename); legacy != path {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			if data, rerr := os.ReadFile(legacy); rerr == nil {
				if werr := os.WriteFile(path, data, 0o600); werr == nil {
					_ = os.Remove(legacy)
					log.Printf("[auth] JWT key migrated from %s to %s (moved out of browsable workspace)", legacy, path)
				}
			}
		}
	}
	if data, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(data))) >= 32 {
		return []byte(strings.TrimSpace(string(data))), nil
	}
	buf := make([]byte, 32)
	for i := range buf {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(keyChars))))
		if err != nil {
			return nil, fmt.Errorf("generate jwt key: %w", err)
		}
		buf[i] = keyChars[n.Int64()]
	}
	if err := os.WriteFile(path, buf, 0600); err != nil {
		return nil, fmt.Errorf("write jwt key: %w", err)
	}
	log.Printf("[auth] New JWT key written to %s", path)
	return buf, nil
}

type authCtxKey int

const authClaimsKey authCtxKey = 1

type artexClaims struct {
	jwt.RegisteredClaims
	Role string `json:"role,omitempty"`
	Ver  int    `json:"ver,omitempty"`
}

var (
	sseTicketsMu sync.Mutex
	sseTickets   = map[string]sseTicketEntry{}
)

type sseTicketEntry struct {
	Role string
	Sub  string
	Exp  time.Time
}

func issueSSETicket(sub, role string) (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	tok := hex.EncodeToString(buf)
	now := time.Now()
	sseTicketsMu.Lock()
	for k, v := range sseTickets {
		if v.Exp.Before(now) {
			delete(sseTickets, k)
		}
	}
	sseTickets[tok] = sseTicketEntry{Role: role, Sub: sub, Exp: now.Add(60 * time.Second)}
	sseTicketsMu.Unlock()
	return tok, nil
}

func consumeSSETicket(tok string) (sseTicketEntry, bool) {
	if tok == "" {
		return sseTicketEntry{}, false
	}
	now := time.Now()
	sseTicketsMu.Lock()
	defer sseTicketsMu.Unlock()
	e, ok := sseTickets[tok]
	if !ok {
		return sseTicketEntry{}, false
	}
	delete(sseTickets, tok) // single-use ticket
	if e.Exp.Before(now) {
		return sseTicketEntry{}, false
	}
	return e, true
}

func (s *Server) revokeTokenPersistent(jti string, exp time.Time) {
	revokeToken(jti, exp)
	if s != nil && s.m != nil && s.m.pg != nil {
		_ = s.m.pg.RevokeJWT(jti, exp)
	}
}

func (s *Server) isTokenRevokedPersistent(jti string) bool {
	if isTokenRevoked(jti) {
		return true
	}
	if s != nil && s.m != nil && s.m.pg != nil {
		if rev, err := s.m.pg.IsJWTRevoked(jti); err == nil && rev {
			return true
		}
	}
	return false
}

func (s *Server) activeTokenVersion() int {
	if s != nil && s.m != nil && s.m.pg != nil {
		if v, err := s.m.pg.GetTokenVersion(); err == nil && v > 0 {
			return v
		}
	}
	return 1
}

// signJWT issues an HS256 token with a unique jti and configurable TTL (default 24h).
func signJWT(key []byte) (string, error) {
	return signJWTWithRole(key, "ARTEX", "admin", 1)
}

func signJWTWithRole(key []byte, sub, role string, ver int) (string, error) {
	jtiBytes := make([]byte, 16)
	if _, err := rand.Read(jtiBytes); err != nil {
		return "", fmt.Errorf("generate jti: %w", err)
	}
	now := time.Now()
	return jwt.NewWithClaims(jwt.SigningMethodHS256, artexClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        hex.EncodeToString(jtiBytes),
			Subject:   sub,
			ExpiresAt: jwt.NewNumericDate(now.Add(configuredJWTTTL())),
			IssuedAt:  jwt.NewNumericDate(now),
		},
		Role: role,
		Ver:  ver,
	}).SignedString(key)
}

func (s *Server) parseArtexClaims(tokenStr string) (*artexClaims, bool) {
	claims := &artexClaims{}
	t, err := jwt.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return s.jwtKey, nil
	})
	if err != nil || !t.Valid {
		return nil, false
	}
	if s.isTokenRevokedPersistent(claims.ID) {
		return nil, false
	}
	curVer := s.activeTokenVersion()
	if (claims.Ver == 0 && curVer > 1) || (claims.Ver > 0 && claims.Ver != curVer) {
		return nil, false
	}
	if claims.Role == "" {
		claims.Role = "admin"
	}
	return claims, true
}

func authRoleFromCtx(ctx context.Context) string {
	if c, ok := ctx.Value(authClaimsKey).(*artexClaims); ok && c != nil && c.Role != "" {
		return c.Role
	}
	return "admin"
}

func authActorFromCtx(ctx context.Context) string {
	if c, ok := ctx.Value(authClaimsKey).(*artexClaims); ok && c != nil && c.Subject != "" {
		return c.Subject
	}
	return "ARTEX"
}

func strictRBACEnabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_STRICT_RBAC")))
	return v == "1" || v == "true" || v == "on" || v == "yes"
}

func (s *Server) requireRole(h http.HandlerFunc, allowed ...string) http.HandlerFunc {
	allowSet := make(map[string]bool, len(allowed))
	for _, r := range allowed {
		allowSet[r] = true
	}
	return func(w http.ResponseWriter, r *http.Request) {
		role := authRoleFromCtx(r.Context())
		if !allowSet[role] {
			writeErr(w, http.StatusForbidden, "insufficient role permissions for this action")
			return
		}
		h(w, r)
	}
}

// POST /api/auth/sse-ticket — exchanges a valid bearer/cookie session for a
// single-use 60-second SSE ticket so EventSource URLs never carry 24h JWTs.
func (s *Server) authSSETicket(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.parseArtexClaims(extractToken(r))
	if !ok {
		writeErr(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	ticket, err := issueSSETicket(claims.Subject, claims.Role)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to issue SSE ticket")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ticket": ticket, "expires_in": 60})
}

func parseJWTClaims(tokenStr string, key []byte) (*jwt.RegisteredClaims, bool) {
	claims := &jwt.RegisteredClaims{}
	t, err := jwt.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return key, nil
	})
	if err != nil || !t.Valid {
		return nil, false
	}
	if isTokenRevoked(claims.ID) {
		return nil, false
	}
	return claims, true
}

// verifyJWT returns true when tokenStr is a valid, non-expired, non-revoked HS256 token.
func verifyJWT(tokenStr string, key []byte) bool {
	_, ok := parseJWTClaims(tokenStr, key)
	return ok
}

// isSSEPath reports whether p is one of the EventSource streaming routes that
// require ?token= query authentication because browsers cannot send Bearer headers.
func isSSEPath(p string) bool {
	return strings.HasSuffix(p, "/stream") ||
		(strings.HasPrefix(p, "/api/side-questions/") && strings.HasSuffix(p, "/events"))
}

// extractToken reads the JWT from Authorization: Bearer header or artex_token cookie.
func extractToken(r *http.Request) string {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	if c, err := r.Cookie("artex_token"); err == nil && c.Value != "" {
		return c.Value
	}
	return ""
}

func legacySSETokenDisabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_DISABLE_LEGACY_SSE_TOKEN")))
	return v == "1" || v == "true" || v == "on" || v == "yes"
}

// extractTokenForRequest allows ?token= strictly on SSE streaming routes (unless
// ARTEX_DISABLE_LEGACY_SSE_TOKEN=1) so bearer tokens are never accepted in URL
// query strings on regular REST endpoints.
func extractTokenForRequest(r *http.Request) string {
	if tok := extractToken(r); tok != "" {
		return tok
	}
	if isSSEPath(r.URL.Path) && !legacySSETokenDisabled() {
		return r.URL.Query().Get("token")
	}
	return ""
}

// requireAuth wraps h with JWT validation.
// /api/auth/* and /api/health are exempt.
func (s *Server) requireAuth(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if strings.HasPrefix(p, "/api/auth/") || p == "/api/health" {
			h.ServeHTTP(w, r)
			return
		}
		if isSSEPath(p) {
			if ticket := r.URL.Query().Get("ticket"); ticket != "" {
				if e, ok := consumeSSETicket(ticket); ok {
					ctx := context.WithValue(r.Context(), authClaimsKey, &artexClaims{
						RegisteredClaims: jwt.RegisteredClaims{Subject: e.Sub},
						Role:             e.Role,
					})
					h.ServeHTTP(w, r.WithContext(ctx))
					return
				}
				writeErr(w, 401, "Invalid or expired SSE ticket")
				return
			}
		}
		tok := extractTokenForRequest(r)
		if tok == "" {
			writeErr(w, 401, "Unauthorized")
			return
		}
		claims, ok := s.parseArtexClaims(tok)
		if !ok {
			writeErr(w, 401, "Invalid or expired token")
			return
		}
		ctx := context.WithValue(r.Context(), authClaimsKey, claims)
		h.ServeHTTP(w, r.WithContext(ctx))
	})
}

// POST /api/auth/logout — revokes the caller's JWT jti persistently until expiry.
func (s *Server) authLogout(w http.ResponseWriter, r *http.Request) {
	tok := extractToken(r)
	if claims, ok := s.parseArtexClaims(tok); ok {
		exp := time.Now().Add(configuredJWTTTL())
		if claims.ExpiresAt != nil {
			exp = claims.ExpiresAt.Time
		}
		s.revokeTokenPersistent(claims.ID, exp)
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// GET /api/auth/status — reports whether the admin password has been initialised.
// 读失败必须回 503 而不是 initialized:false：前端在 initialized:false 时会把用户
// 送到 /setup 去设置密码（login/page.tsx），把数据库故障包装成 200 等于把用户往
// 覆盖已有密码的路上推。
func (s *Server) authStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	hash, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	writeJSON(w, 200, map[string]any{"initialized": hash != ""})
}

// POST /api/auth/init — sets the password for the first time; rejected if already set.
func (s *Server) authInit(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	existing, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if existing != "" {
		writeErr(w, 403, "Password is already set")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil || req.Password == "" {
		writeErr(w, 400, "Password cannot be empty")
		return
	}
	if msg := validatePassword(req.Password); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "Failed to hash password")
		return
	}
	// 用 INSERT ... ON CONFLICT DO NOTHING 而不是 upsert：上面那次 GetSetting 只是
	// 快速失败路径，真正"仅首次可设"的保证落在主键约束上。bcrypt 要跑几十毫秒，
	// 这期间别的请求完全可能先把密码设好，而读检查本身也可能因故障而失效。
	inserted, err := pg.InsertSettingIfAbsent(authPassKey, string(hash))
	if err != nil {
		writeErr(w, 500, "Failed to save: "+err.Error())
		return
	}
	if !inserted {
		writeErr(w, 403, "Password is already set")
		return
	}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		writeErr(w, 500, "Failed to generate token")
		return
	}
	writeJSON(w, 200, map[string]any{"token": tok})
}

// POST /api/auth/change-password — changes the admin password. Requires a valid
// token (this route is under /api/auth/* which requireAuth exempts, so the token
// is validated here) AND the current password.
func (s *Server) authChangePassword(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	claims, ok := s.parseArtexClaims(extractToken(r))
	if !ok {
		writeErr(w, 401, "Unauthorized")
		return
	}
	if claims.Role != "admin" {
		writeErr(w, 403, "Admin role required to change the platform password")
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	if req.NewPassword == "" {
		writeErr(w, 400, "New password cannot be empty")
		return
	}
	if msg := validatePassword(req.NewPassword); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, ok, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if !ok || hash == "" {
		writeErr(w, 403, "Password is not initialized. Please set a password first.")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.OldPassword)); err != nil {
		writeErr(w, 401, "Current password is incorrect")
		return
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "Failed to hash password")
		return
	}
	if err := pg.SetSetting(authPassKey, string(newHash)); err != nil {
		writeErr(w, 500, "Failed to save: "+err.Error())
		return
	}
	// Bump token_version so all previously issued JWTs are immediately invalidated.
	_, _ = pg.BumpTokenVersion()
	writeJSON(w, 200, map[string]any{"ok": true})
}

// POST /api/auth/login — validates username/password and returns a JWT.
func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	now := time.Now()
	if allowed, retry := defaultLoginLimiter.allow(ip, now, configuredLoginMaxAttempts(), loginAttemptWindow); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
		writeErr(w, 429, "Too many failed login attempts. Please try again later.")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	if req.Username != "ARTEX" {
		if u, uerr := pg.GetApprovalUser(req.Username); uerr == nil && u != nil && !u.Disabled {
			if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(req.Password)) == nil {
				defaultLoginLimiter.reset(ip)
				tok, err := signJWTWithRole(s.jwtKey, u.Username, u.Role, s.activeTokenVersion())
				if err != nil {
					writeErr(w, 500, "Failed to generate token")
					return
				}
				writeJSON(w, 200, map[string]any{"token": tok, "role": u.Role, "username": u.Username})
				return
			}
		}
		defaultLoginLimiter.recordFailure(ip, now)
		recordAuthFailure()
		writeErr(w, 401, "Invalid username or password")
		return
	}
	hash, ok, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if !ok || hash == "" {
		writeErr(w, 403, "Password is not initialized. Please set a password first.")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)); err != nil {
		defaultLoginLimiter.recordFailure(ip, now)
		recordAuthFailure()
		writeErr(w, 401, "Invalid username or password")
		return
	}
	defaultLoginLimiter.reset(ip)
	tok, err := signJWTWithRole(s.jwtKey, "ARTEX", "admin", s.activeTokenVersion())
	if err != nil {
		writeErr(w, 500, "Failed to generate token")
		return
	}
	writeJSON(w, 200, map[string]any{"token": tok})
}
