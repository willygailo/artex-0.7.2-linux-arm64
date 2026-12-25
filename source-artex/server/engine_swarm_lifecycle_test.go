package server

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestIntentRiskGateAllowed(t *testing.T) {
	e := &Engine{}
	task := &Task{ID: "1"}

	// Empty risk_gate stays backward-compatible and allowed.
	ok, reason := e.intentRiskGateAllowed(task, &db.Node{Payload: json.RawMessage(`{"summary":"legacy"}`)})
	if !ok || reason != "" {
		t.Fatalf("expected legacy intent allowed, got (%v,%q)", ok, reason)
	}

	// read_only is allowed immediately.
	ok, reason = e.intentRiskGateAllowed(task, &db.Node{Payload: json.RawMessage(`{"risk_gate":"read_only"}`)})
	if !ok || reason != "" {
		t.Fatalf("expected read_only intent allowed, got (%v,%q)", ok, reason)
	}

	// destructive_blocked is always rejected.
	ok, reason = e.intentRiskGateAllowed(task, &db.Node{Payload: json.RawMessage(`{"risk_gate":"destructive_blocked"}`)})
	if ok || reason != "destructive_blocked" {
		t.Fatalf("expected destructive_blocked rejected, got (%v,%q)", ok, reason)
	}

	// requires_approval waits until approval_granted=true.
	ok, reason = e.intentRiskGateAllowed(task, &db.Node{Payload: json.RawMessage(`{"risk_gate":"requires_approval"}`)})
	if ok || reason != "requires_approval" {
		t.Fatalf("expected requires_approval paused, got (%v,%q)", ok, reason)
	}
	ok, reason = e.intentRiskGateAllowed(task, &db.Node{Payload: json.RawMessage(`{"risk_gate":"requires_approval","approval_granted":true}`)})
	if !ok || reason != "" {
		t.Fatalf("expected approved requires_approval allowed, got (%v,%q)", ok, reason)
	}
}

func TestAutoChainSeveritiesAndSelection(t *testing.T) {
	t.Setenv("ARTEX_AUTO_CHAIN_SEVERITIES", "")
	sevs := autoChainSeverities()
	if !sevs["critical"] || !sevs["high"] || sevs["low"] {
		t.Fatalf("unexpected default auto-chain severities: %+v", sevs)
	}
	if shouldAutoChainFinding(&db.DBFinding{Severity: "critical", VerificationState: "unverified"}, sevs) {
		t.Fatalf("unverified finding should not auto-chain to Wave 6")
	}
	if !shouldAutoChainFinding(&db.DBFinding{Severity: "high", VerificationState: "confirmed"}, sevs) {
		t.Fatalf("confirmed high finding should auto-chain")
	}
	if !shouldAutoChainFinding(&db.DBFinding{Severity: "low", IsKEV: true, VerificationState: "confirmed"}, sevs) {
		t.Fatalf("confirmed KEV finding should always auto-chain")
	}

	t.Setenv("ARTEX_AUTO_CHAIN_SEVERITIES", "off")
	if got := autoChainSeverities(); len(got) != 0 {
		t.Fatalf("expected empty map when off, got %+v", got)
	}
}

func TestParsePreflightHypothesisAndAuthorizedPlaybook(t *testing.T) {
	layer, title := parsePreflightHypothesis("[dns] Verify DNSSEC and DMARC")
	if layer != "dns" || title != "Verify DNSSEC and DMARC" {
		t.Fatalf("unexpected parsed hypothesis: layer=%q title=%q", layer, title)
	}
	layer, title = parsePreflightHypothesis("General API baseline")
	if layer != "process" || title != "General API baseline" {
		t.Fatalf("unexpected default parsed hypothesis: layer=%q title=%q", layer, title)
	}
	found := false
	for _, pb := range builtinPlaybooks {
		if pb.Key == "authorized_lifecycle_v2" {
			found = true
			if len(pb.SpecialistRoles) != 17 || len(pb.CoverageChecklist) != 6 {
				t.Fatalf("unexpected authorized_lifecycle_v2 shape: roles=%d checklist=%d", len(pb.SpecialistRoles), len(pb.CoverageChecklist))
			}
		}
	}
	if !found {
		t.Fatalf("expected authorized_lifecycle_v2 playbook in builtinPlaybooks")
	}
}
