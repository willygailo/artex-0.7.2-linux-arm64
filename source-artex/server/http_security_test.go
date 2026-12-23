package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestCORSAllowlist(t *testing.T) {
	t.Setenv("ARTEX_CORS_ORIGINS", "https://artex.internal.example")
	h := cors(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Disallowed origin must not receive Access-Control-Allow-Origin.
	reqBad := httptest.NewRequest(http.MethodGet, "/api/stats", nil)
	reqBad.Header.Set("Origin", "https://evil.example")
	recBad := httptest.NewRecorder()
	h.ServeHTTP(recBad, reqBad)
	if got := recBad.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("expected empty ACAO for untrusted origin, got %q", got)
	}

	// Allowed origin receives exact echo + Authorization header support.
	reqOK := httptest.NewRequest(http.MethodOptions, "/api/stats", nil)
	reqOK.Header.Set("Origin", "https://artex.internal.example")
	recOK := httptest.NewRecorder()
	h.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusNoContent {
		t.Fatalf("expected 204 preflight, got %d", recOK.Code)
	}
	if got := recOK.Header().Get("Access-Control-Allow-Origin"); got != "https://artex.internal.example" {
		t.Fatalf("expected exact origin echo, got %q", got)
	}
	if got := recOK.Header().Get("Access-Control-Allow-Headers"); got != "Content-Type, Authorization" {
		t.Fatalf("expected Authorization in allowed headers, got %q", got)
	}
}

func TestHealthzAndReadyzFailClosed(t *testing.T) {
	s := &Server{}
	hz := httptest.NewRecorder()
	s.healthz(hz, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if hz.Code != http.StatusOK {
		t.Fatalf("healthz expected 200, got %d", hz.Code)
	}

	rz := httptest.NewRecorder()
	s.readyz(rz, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rz.Code != http.StatusServiceUnavailable {
		t.Fatalf("readyz without manager expected 503, got %d", rz.Code)
	}
}

func TestSSEQueryTokenRestriction(t *testing.T) {
	restReq := httptest.NewRequest(http.MethodGet, "/api/stats?token=secret", nil)
	if got := extractTokenForRequest(restReq); got != "" {
		t.Fatalf("REST route must ignore ?token=, got %q", got)
	}
	for _, path := range []string{
		"/api/logs/stream?token=tok1",
		"/api/update/stream?token=tok2",
		"/api/exploration/activity/stream?token=tok3",
		"/api/side-questions/abc123/events?token=tok4",
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if got := extractTokenForRequest(req); got == "" {
			t.Fatalf("SSE route %s must accept ?token=", path)
		}
	}
}

func TestLoginRateLimiterAndJWTRevocation(t *testing.T) {
	lim := &loginRateLimiter{attempts: map[string][]time.Time{}}
	now := time.Now()
	for i := 0; i < 3; i++ {
		if ok, _ := lim.allow("10.0.0.1", now, 3, time.Minute); !ok {
			t.Fatalf("attempt %d should be allowed", i+1)
		}
		lim.recordFailure("10.0.0.1", now)
	}
	if ok, _ := lim.allow("10.0.0.1", now, 3, time.Minute); ok {
		t.Fatal("4th attempt should be rate-limited")
	}
	lim.reset("10.0.0.1")
	if ok, _ := lim.allow("10.0.0.1", now, 3, time.Minute); !ok {
		t.Fatal("reset should restore access")
	}

	key := []byte("0123456789abcdef0123456789abcdef")
	tok, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	claims, ok := parseJWTClaims(tok, key)
	if !ok || claims.ID == "" {
		t.Fatalf("expected valid token with jti, got ok=%v claims=%+v", ok, claims)
	}
	revokeToken(claims.ID, time.Now().Add(time.Minute))
	if verifyJWT(tok, key) {
		t.Fatal("revoked token must be rejected")
	}
}
