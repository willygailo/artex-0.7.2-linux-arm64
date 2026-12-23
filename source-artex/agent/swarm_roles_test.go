package agent

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestSwarmRolesCatalogAndNormalization(t *testing.T) {
	roles := SwarmRoles()
	if len(roles) != 17 {
		t.Fatalf("expected 17 swarm roles, got %d", len(roles))
	}
	keyRe := regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	for _, r := range roles {
		if !keyRe.MatchString(r.Key) {
			t.Fatalf("role key %q violates PostgreSQL agents_key_check", r.Key)
		}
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
	if got := IntentRole(&db.Node{Payload: json.RawMessage(`{"summary":"scan","role":"nuclei_worker"}`)}); got != "nuclei_worker" {
		t.Fatalf("expected nuclei_worker, got %q", got)
	}
	if got := IntentRole(&db.Node{Payload: json.RawMessage(`{"summary":"scan","role":"nuclei-worker"}`)}); got != "nuclei_worker" {
		t.Fatalf("expected legacy hyphenated role to normalize to nuclei_worker, got %q", got)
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
	for _, want := range []string{"recon_worker", "service_worker", "nuclei_worker", "webapp_worker", "secrets_worker", "verifier_worker", "cms_worker", "sast_worker", "browser_worker", "cloud_worker", "osint_scope_worker", "auth_sso_worker", "iac_k8s_worker", "realtime_api_worker", "purple_team_worker", "cve_intel_worker", "remediation_worker"} {
		if !strings.Contains(got, want) {
			t.Fatalf("plannerSystem missing swarm role %q", want)
		}
	}
}

func TestSwarmRoleEnumMatchesCatalog(t *testing.T) {
	enum := swarmRoleEnum()
	roles := SwarmRoles()
	if len(enum) != len(roles)+1 {
		t.Fatalf("expected %d roles in swarmRoleEnum (incl. worker), got %d", len(roles)+1, len(enum))
	}
	seen := map[string]bool{}
	for _, k := range enum {
		seen[k] = true
	}
	for _, want := range []string{"worker", "cve_intel_worker", "remediation_worker"} {
		if !seen[want] {
			t.Fatalf("swarmRoleEnum missing %q", want)
		}
	}
	for _, r := range roles {
		if !seen[r.Key] {
			t.Fatalf("swarmRoleEnum missing catalog role %q", r.Key)
		}
	}
}
