package server

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveJWTKeyDir(t *testing.T) {
	t.Setenv("ARTEX_JWT_KEY_DIR", "")
	if got := resolveJWTKeyDir("/default/dir"); got != "/default/dir" {
		t.Fatalf("expected fallback dir, got %q", got)
	}

	custom := filepath.Join(t.TempDir(), "keys")
	t.Setenv("ARTEX_JWT_KEY_DIR", custom)
	got := resolveJWTKeyDir("/default/dir")
	if got != custom {
		t.Fatalf("expected %q, got %q", custom, got)
	}
	if _, err := os.Stat(custom); err != nil {
		t.Fatalf("expected custom key dir created, err=%v", err)
	}

	k1, err := loadOrCreateJWTKey(got, t.TempDir())
	if err != nil || len(k1) < 32 {
		t.Fatalf("loadOrCreateJWTKey create failed: len=%d err=%v", len(k1), err)
	}
	k2, err := loadOrCreateJWTKey(got, t.TempDir())
	if err != nil || string(k1) != string(k2) {
		t.Fatalf("expected persisted jwt key to reload identically")
	}
}

func TestEnvTurnBudgetFallback(t *testing.T) {
	t.Setenv("ARTEX_INTENT_BUDGET_TURNS", "15")
	t.Setenv("ARTEX_TASK_BUDGET_TURNS", "60")

	if got := envTurnBudgetFallback("worker"); got != 15 {
		t.Fatalf("worker budget: got %d, want 15", got)
	}
	if got := envTurnBudgetFallback("planner"); got != 60 {
		t.Fatalf("planner budget: got %d, want 60", got)
	}
	if got := envTurnBudgetFallback("mainagent"); got != 60 {
		t.Fatalf("mainagent budget: got %d, want 60", got)
	}
	if got := envTurnBudgetFallback("other"); got != 0 {
		t.Fatalf("other budget: got %d, want 0", got)
	}

	t.Setenv("ARTEX_INTENT_BUDGET_TURNS", "invalid")
	if got := envTurnBudgetFallback("worker"); got != 0 {
		t.Fatalf("invalid budget should return 0, got %d", got)
	}
}
