package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestNormalizeRiskGate(t *testing.T) {
	cases := []struct {
		in     string
		want   string
		wantOK bool
	}{
		{"", "", true},
		{"read_only", "read_only", true},
		{"  REQUIRES_APPROVAL ", "requires_approval", true},
		{"destructive_blocked", "destructive_blocked", true},
		{"yolo", "", false},
	}
	for _, tc := range cases {
		got, ok := NormalizeRiskGate(tc.in)
		if got != tc.want || ok != tc.wantOK {
			t.Fatalf("NormalizeRiskGate(%q) = (%q,%v), want (%q,%v)", tc.in, got, ok, tc.want, tc.wantOK)
		}
	}
}

func TestRedactNonEmptyStrings(t *testing.T) {
	in := []string{
		"  ",
		"Assumed standard ports 80/443",
		"Assumed standard ports 80/443",
		"Token AKIAIOSFODNN7EXAMPLE leaked in note",
	}
	out := redactNonEmptyStrings(in)
	if len(out) != 2 {
		t.Fatalf("expected 2 deduplicated non-empty items, got %d: %+v", len(out), out)
	}
	if strings.Contains(out[1], "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("expected secret redaction in assumptions, got %q", out[1])
	}
}

func TestCompactIntentsPreservesLifecycleMetadata(t *testing.T) {
	payload, _ := json.Marshal(map[string]any{
		"summary":     "Check TLS headers",
		"role":        "recon_worker",
		"wave":        1,
		"rationale":   "Verify edge TLS baseline",
		"fallback":    "Fallback to passive DNS",
		"assumptions": []string{"Default HTTPS port 443"},
		"risk_gate":   "read_only",
	})
	rows := compactIntents([]*db.Node{{ID: 42, State: "open", Payload: payload}}, map[int64][]int64{}, map[int64][]int64{})
	if len(rows) != 1 {
		t.Fatalf("expected 1 compact intent, got %d", len(rows))
	}
	r := rows[0]
	if r["rationale"] != "Verify edge TLS baseline" || r["fallback"] != "Fallback to passive DNS" || r["risk_gate"] != "read_only" {
		t.Fatalf("missing lifecycle metadata in compact intent: %+v", r)
	}
	if r["assumptions"] == nil {
		t.Fatalf("expected assumptions in compact intent: %+v", r)
	}
}

func TestAddOneIntentRejectsDestructiveBlocked(t *testing.T) {
	ts := &ToolSet{}
	_, err := ts.addOneIntent(intentItem{
		Summary:  "Attempt destructive action",
		RiskGate: "destructive_blocked",
	})
	if err == nil || !strings.Contains(err.Error(), "destructive_blocked") {
		t.Fatalf("expected destructive_blocked rejection error, got %v", err)
	}
}
