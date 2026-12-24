package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/golang-jwt/jwt/v5"
)

func TestUsersAPIRejectsNonAdminAndBadInputs(t *testing.T) {
	s := &Server{m: &Manager{}}
	// RBAC wrapper blocks viewer & operator from listing/creating users.
	called := false
	h := s.requireRole(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}, "admin")
	for _, role := range []string{"viewer", "operator", "approver"} {
		req := httptest.NewRequest(http.MethodGet, "/api/users", nil)
		req = req.WithContext(context.WithValue(req.Context(), authClaimsKey, &artexClaims{
			RegisteredClaims: jwt.RegisteredClaims{Subject: role + "-u"},
			Role:             role,
		}))
		rr := httptest.NewRecorder()
		h(rr, req)
		if rr.Code != http.StatusForbidden || called {
			t.Fatalf("role %s expected 403, got %d called=%v", role, rr.Code, called)
		}
	}

	// AuthUser JSON must never serialize password_hash.
	raw, err := json.Marshal(db.AuthUser{ID: 1, Username: "alice", PasswordHash: "secret-hash", Role: "approver"})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if bytes.Contains(raw, []byte("secret-hash")) || bytes.Contains(raw, []byte("password_hash")) {
		t.Fatalf("AuthUser leaked password_hash: %s", string(raw))
	}

	// Legacy SSE token gate honors ARTEX_DISABLE_LEGACY_SSE_TOKEN.
	t.Setenv("ARTEX_DISABLE_LEGACY_SSE_TOKEN", "1")
	req := httptest.NewRequest(http.MethodGet, "/api/logs/stream?token=old-jwt", nil)
	if got := extractTokenForRequest(req); got != "" {
		t.Fatalf("expected legacy SSE ?token= blocked when env=1, got %q", got)
	}
	t.Setenv("ARTEX_DISABLE_LEGACY_SSE_TOKEN", "0")
	if got := extractTokenForRequest(req); got != "old-jwt" {
		t.Fatalf("expected legacy SSE ?token= allowed when env=0, got %q", got)
	}
}
