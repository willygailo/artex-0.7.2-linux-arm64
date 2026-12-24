package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func TestSSETicketSingleUse(t *testing.T) {
	tok, err := issueSSETicket("op-1", "operator")
	if err != nil {
		t.Fatalf("issueSSETicket: %v", err)
	}
	entry, ok := consumeSSETicket(tok)
	if !ok || entry.Sub != "op-1" || entry.Role != "operator" {
		t.Fatalf("first consume failed: ok=%v entry=%+v", ok, entry)
	}
	if _, ok := consumeSSETicket(tok); ok {
		t.Fatal("expected single-use ticket to be rejected on second consume")
	}
}

func TestRequireRoleEnforcesAllowlist(t *testing.T) {
	s := &Server{}
	called := false
	h := s.requireRole(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}, "admin", "approver")

	// viewer -> 403
	reqViewer := httptest.NewRequest(http.MethodPost, "/api/tasks/1/roe/revoke", nil)
	reqViewer = reqViewer.WithContext(context.WithValue(reqViewer.Context(), authClaimsKey, &artexClaims{
		RegisteredClaims: jwt.RegisteredClaims{Subject: "v1"},
		Role:             "viewer",
	}))
	rr := httptest.NewRecorder()
	h(rr, reqViewer)
	if rr.Code != http.StatusForbidden || called {
		t.Fatalf("viewer expected 403 without calling handler, got %d called=%v", rr.Code, called)
	}

	// approver -> 200
	reqApprover := httptest.NewRequest(http.MethodPost, "/api/tasks/1/roe/revoke", nil)
	reqApprover = reqApprover.WithContext(context.WithValue(reqApprover.Context(), authClaimsKey, &artexClaims{
		RegisteredClaims: jwt.RegisteredClaims{Subject: "a1"},
		Role:             "approver",
	}))
	rr2 := httptest.NewRecorder()
	h(rr2, reqApprover)
	if rr2.Code != http.StatusOK || !called {
		t.Fatalf("approver expected 200 calling handler, got %d called=%v", rr2.Code, called)
	}
}

func TestParseArtexClaimsVersionGate(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	s := &Server{jwtKey: key}
	tok, err := signJWTWithRole(key, "alice", "approver", 1)
	if err != nil {
		t.Fatalf("signJWTWithRole: %v", err)
	}
	claims, ok := s.parseArtexClaims(tok)
	if !ok || claims.Role != "approver" || claims.Ver != 1 {
		t.Fatalf("expected valid approver v1 claims, got ok=%v claims=%+v", ok, claims)
	}
	badVer, err := signJWTWithRole(key, "alice", "approver", 99)
	if err != nil {
		t.Fatalf("signJWTWithRole badVer: %v", err)
	}
	if _, ok := s.parseArtexClaims(badVer); ok {
		t.Fatal("expected mismatched token_version to be rejected")
	}
}

func TestStrictRBACEnv(t *testing.T) {
	t.Setenv("ARTEX_STRICT_RBAC", "0")
	if strictRBACEnabled() {
		t.Fatal("expected strictRBACEnabled=false for 0")
	}
	t.Setenv("ARTEX_STRICT_RBAC", "1")
	if !strictRBACEnabled() {
		t.Fatal("expected strictRBACEnabled=true for 1")
	}
}
