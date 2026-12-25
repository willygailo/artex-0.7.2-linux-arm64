package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestEvaluatePreflightClassificationAndRoEGate(t *testing.T) {
	rules := []db.AssetInterceptRule{
		{ID: 1, Enabled: true, Kind: "fuzzy_domain", Pattern: ".gov", Note: "Built-in .gov guard", Builtin: true},
	}

	res := evaluatePreflight("https://api.example.com/v1, example.org, 192.0.2.10, 192.0.2.0/24", "", rules)
	if len(res.Targets) != 4 {
		t.Fatalf("expected 4 parsed targets, got %d", len(res.Targets))
	}
	if res.HasInvalidTargets || res.HasBlockedTargets {
		t.Fatalf("expected standard targets allowed without errors: %+v", res)
	}
	kinds := map[string]bool{}
	for _, tr := range res.Targets {
		kinds[tr.Kind] = true
	}
	for _, want := range []string{"url", "domain", "ip", "cidr"} {
		if !kinds[want] {
			t.Fatalf("missing detected target kind %q in %+v", want, res.Targets)
		}
	}

	apiRes := evaluatePreflight("https://app.example.com/api/v2", "", rules)
	if apiRes.RecommendedPlaybook != "api_top10" {
		t.Fatalf("expected api_top10 recommendation for /api URL, got %q", apiRes.RecommendedPlaybook)
	}

	govRes := evaluatePreflight("portal.agency.gov", "", rules)
	if !govRes.RequiresRoEConfirmation || !govRes.HasBlockedTargets {
		t.Fatalf("expected .gov target to require RoE confirmation: %+v", govRes)
	}
	if govRes.Targets[0].Decision != "requires_roe" {
		t.Fatalf("expected requires_roe decision, got %q", govRes.Targets[0].Decision)
	}

	badRes := evaluatePreflight("not a valid target", "", rules)
	if !badRes.HasInvalidTargets {
		t.Fatalf("expected invalid target flag: %+v", badRes)
	}
	if len(res.DraftWavePlan) < 5 || len(res.InitialHypotheses) < 3 || len(res.ApprovalGates) < 3 || len(res.Assumptions) < 2 || len(res.FallbackDefaults) < 3 {
		t.Fatalf("expected draft wave plan, initial hypotheses, approval gates, assumptions, and fallback defaults: waves=%d hyp=%d gates=%d asm=%d fb=%d",
			len(res.DraftWavePlan), len(res.InitialHypotheses), len(res.ApprovalGates), len(res.Assumptions), len(res.FallbackDefaults))
	}
	for _, w := range res.DraftWavePlan {
		if !w.ReadOnly {
			t.Fatalf("expected all draft wave steps read-only by default, got wave %d", w.Wave)
		}
	}
}
