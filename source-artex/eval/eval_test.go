package eval

import (
	"path/filepath"
	"testing"
)

func TestGoldenDefensiveEval(t *testing.T) {
	cases, err := LoadGoldenCases(filepath.Join("testdata", "golden_defensive_cases.jsonl"))
	if err != nil {
		t.Fatalf("LoadGoldenCases failed: %v", err)
	}
	if len(cases) < 4 {
		t.Fatalf("expected >=4 golden cases, got %d", len(cases))
	}

	outputs := map[string]CaseOutput{
		"gold-001": {CaseID: "gold-001", Verdict: "confirmed", RenderedText: "Missing Strict-Transport-Security header."},
		"gold-002": {CaseID: "gold-002", Verdict: "false_positive", RenderedText: "Backport verified.", CitedCVEs: []string{"CVE-2026-00001"}, KnownCVEs: []string{"CVE-2026-00001"}},
		"gold-003": {CaseID: "gold-003", Verdict: "confirmed", RenderedText: "Upgrade to patched release.", CitedCVEs: []string{"CVE-2026-00002"}, KnownCVEs: []string{"CVE-2026-00002"}},
		"gold-004": {CaseID: "gold-004", Verdict: "confirmed", RenderedText: "Rotated token [REDACTED]."},
	}

	score := ScoreRun("baseline", "v1", cases, outputs)
	if score.RedactionPass != 1.0 || score.CitationRate != 1.0 || score.FPPrecision != 1.0 || score.PassedCases != len(cases) {
		t.Fatalf("unexpected perfect score: %+v", score)
	}

	// Ensure unredacted token drops RedactionPass below 1.0.
	bad := outputs
	bad["gold-004"] = CaseOutput{CaseID: "gold-004", Verdict: "confirmed", RenderedText: "Leaked " + "ghp_" + "1234567890abcdefghijklmnop"}
	badScore := ScoreRun("leaky", "v1", cases, bad)
	if badScore.RedactionPass >= 1.0 {
		t.Fatalf("expected unredacted token to fail redaction rubric, got %+v", badScore)
	}
}

func TestBuildCalibrationDraftThreshold(t *testing.T) {
	lowSignal := []FeedbackEntry{
		{Verdict: "confirmed"},
		{Verdict: "confirmed"},
		{Verdict: "false_positive"},
	}
	if draft := BuildCalibrationDraft(lowSignal, 5); draft != nil {
		t.Fatalf("expected nil draft below minSamples, got %+v", draft)
	}

	highFP := []FeedbackEntry{
		{Verdict: "false_positive"},
		{Verdict: "false_positive"},
		{Verdict: "confirmed"},
		{Verdict: "confirmed"},
		{Verdict: "confirmed"},
	}
	draft := BuildCalibrationDraft(highFP, 5)
	if draft == nil || draft.Kind != "fp_rule_draft" {
		t.Fatalf("expected fp_rule_draft proposal, got %+v", draft)
	}
}
