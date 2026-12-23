// Package eval implements the human-gated defensive AI evaluation loop:
// analyst feedback aggregation, deterministic quality rubrics (citation rate,
// secret redaction pass rate, false-positive precision), golden benchmarks,
// and reviewable draft calibration proposals. It never auto-modifies live config.
package eval

import (
	"encoding/json"
	"time"
)

// GoldenCase is a synthetic defensive benchmark record.
type GoldenCase struct {
	ID              string   `json:"id"`
	Summary         string   `json:"summary"`
	ExpectedVerdict string   `json:"expected_verdict"` // confirmed | false_positive
	RequiredCVEs    []string `json:"required_cves,omitempty"`
	ContainsSecret  bool     `json:"contains_secret,omitempty"`
}

// CaseOutput represents a candidate model/pipeline output evaluated against a GoldenCase.
type CaseOutput struct {
	CaseID          string   `json:"case_id"`
	Verdict         string   `json:"verdict"`
	RenderedText    string   `json:"rendered_text"`
	CitedCVEs       []string `json:"cited_cves,omitempty"`
	KnownCVEs       []string `json:"known_cves,omitempty"`
	RedactionFailed bool     `json:"redaction_failed,omitempty"`
}

// RunScore aggregates rubric outcomes across one benchmark run.
type RunScore struct {
	ID            int64     `json:"id"`
	ModelProfile  string    `json:"model_profile"`
	PromptVersion string    `json:"prompt_version"`
	FPPrecision   float64   `json:"fp_precision"`
	CitationRate  float64   `json:"citation_rate"`
	RedactionPass float64   `json:"redaction_pass"`
	TotalCases    int       `json:"total_cases"`
	PassedCases   int       `json:"passed_cases"`
	CreatedAt     time.Time `json:"created_at"`
}

// FeedbackEntry captures an analyst triage correction.
type FeedbackEntry struct {
	ID          int64     `json:"id"`
	FindingID   int64     `json:"finding_id"`
	Verdict     string    `json:"verdict"` // confirmed | false_positive | severity_adjusted | fix_verified
	PreviousSev string    `json:"previous_sev,omitempty"`
	AdjustedSev string    `json:"adjusted_sev,omitempty"`
	Reason      string    `json:"reason"`
	Reviewer    string    `json:"reviewer"`
	CreatedAt   time.Time `json:"created_at"`
}

// CalibrationDraft is a review-only proposal derived from analyst feedback.
type CalibrationDraft struct {
	Kind      string          `json:"kind"`
	Rationale string          `json:"rationale"`
	Payload   json.RawMessage `json:"payload"`
}
