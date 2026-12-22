package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestSwarmRolesCatalogAndNormalization(t *testing.T) {
	roles := SwarmRoles()
	if len(roles) != 6 {
		t.Fatalf("expected 6 swarm roles, got %d", len(roles))
	}
	for _, r := range roles {
		if r.Key == "" || r.Name == "" || r.MaxConcurrent <= 0 || strings.TrimSpace(r.DefaultPrompt) == "" {
			t.Fatalf("incomplete role definition: %+v", r)
		}
		if got, ok := NormalizeSwarmRole(strings.ToUpper(r.Key)); !ok || got != r.Key {
			t.Fatalf("NormalizeSwarmRole(%q) = (%q, %v)", r.Key, got, ok)
		}
	}
	if got, ok := NormalizeSwarmRole(""); !ok || got != "worker" {
		t.Fatalf("empty role should default to worker, got (%q, %v)", got, ok)
	}
	if got, ok := NormalizeSwarmRole("worker"); !ok || got != "worker" {
		t.Fatalf("worker role should remain valid, got (%q, %v)", got, ok)
	}
	if _, ok := NormalizeSwarmRole("unknown-role"); ok {
		t.Fatal("unknown role should fail validation")
	}
}

func TestIntentRoleFallback(t *testing.T) {
	if got := IntentRole(nil); got != "worker" {
		t.Fatalf("nil node should default to worker, got %q", got)
	}
	if got := IntentRole(&db.Node{Payload: json.RawMessage(`{"summary":"scan"}`)}); got != "worker" {
		t.Fatalf("missing role should default to worker, got %q", got)
	}
	if got := IntentRole(&db.Node{Payload: json.RawMessage(`{"summary":"scan","role":"nuclei-worker"}`)}); got != "nuclei-worker" {
		t.Fatalf("expected nuclei-worker, got %q", got)
	}
	if got := IntentRole(&db.Node{Payload: json.RawMessage(`{"summary":"scan","role":"bogus"}`)}); got != "worker" {
		t.Fatalf("unknown payload role should safely fall back to worker, got %q", got)
	}
}

func TestPlannerSystemIncludesSwarmRoles(t *testing.T) {
	prev := PromptOverride
	PromptOverride = func(string) (string, bool) { return "PLANNER {{.Goal}}", true }
	defer func() { PromptOverride = prev }()
	got := plannerSystem("Assess example.com", "/data", "/data")
	for _, want := range []string{"recon-worker", "service-worker", "nuclei-worker", "webapp-worker", "secrets-worker", "verifier-worker"} {
		if !strings.Contains(got, want) {
			t.Fatalf("plannerSystem missing swarm role %q", want)
		}
	}
}
