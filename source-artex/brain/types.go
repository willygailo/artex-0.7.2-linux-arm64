// Package brain provides the defensive knowledge index, deterministic
// asset-to-CVE correlation, verified triage memory, and citation grounding.
// It strictly operates on defensive intelligence and human-verified outcomes.
package brain

import (
	"encoding/json"
	"time"
)

// KBDocument is a redacted, searchable entry in the defensive knowledge base.
type KBDocument struct {
	ID         int64           `json:"id"`
	SourceType string          `json:"source_type"` // cve | cwe | owasp | policy | verified_fix
	SourceKey  string          `json:"source_key"`  // e.g. CVE-2026-12345, TLS-001
	Title      string          `json:"title"`
	Body       string          `json:"body"`
	Metadata   json.RawMessage `json:"metadata,omitempty"`
	Rank       float64         `json:"rank,omitempty"`
	UpdatedAt  time.Time       `json:"updated_at"`
}

// Citation links a defensive claim back to a verifiable source record.
type Citation struct {
	Kind   string `json:"kind"` // cve | kb | evidence_sha256
	Ref    string `json:"ref"`
	Exists bool   `json:"exists"`
	Note   string `json:"note,omitempty"`
}

// Proposal is a human-gated improvement suggestion staged in draft status.
type Proposal struct {
	ID         int64           `json:"id"`
	Kind       string          `json:"kind"`   // kb_note | fp_rule_draft | risk_weight_draft | prompt_patch
	Status     string          `json:"status"` // draft | approved | rejected
	Rationale  string          `json:"rationale"`
	Payload    json.RawMessage `json:"payload"`
	ProposedBy string          `json:"proposed_by"`
	ReviewedBy string          `json:"reviewed_by,omitempty"`
	ReviewedAt *time.Time      `json:"reviewed_at,omitempty"`
	CreatedAt  time.Time       `json:"created_at"`
}

// AssetCandidate describes an authorized inventory item for deterministic correlation.
type AssetCandidate struct {
	ID               int64  `json:"id"`
	Name             string `json:"name"`
	Ecosystem        string `json:"ecosystem,omitempty"`
	InstalledVersion string `json:"installed_version,omitempty"`
	Exposure         string `json:"exposure,omitempty"`    // external | internal | isolated
	Criticality      string `json:"criticality,omitempty"` // critical | high | medium | low
	BackportStatus   string `json:"backport_status,omitempty"`
	Reachable        *bool  `json:"reachable,omitempty"`
}

// AdvisoryInput carries normalized CVE advisory inputs for correlation.
type AdvisoryInput struct {
	CVEID          string  `json:"cve_id"`
	Severity       string  `json:"severity"`
	CVSSV31Score   float64 `json:"cvss_v31_score"`
	CVSSV4Score    float64 `json:"cvss_v4_score"`
	EPSSScore      float64 `json:"epss_score"`
	EPSSPercentile float64 `json:"epss_percentile"`
	IsKEV          bool    `json:"is_kev"`
	KEVRansomware  string  `json:"kev_ransomware,omitempty"`
	FixedVersion   string  `json:"fixed_version,omitempty"`
	PatchAvailable bool    `json:"patch_available"`
	ZeroDayRisk    bool    `json:"zero_day_risk"`
}

// CorrelationResult joins an asset and advisory with deterministic risk & FP rationale.
type CorrelationResult struct {
	AssetID       int64    `json:"asset_id"`
	AssetName     string   `json:"asset_name"`
	CVEID         string   `json:"cve_id"`
	RiskScore     float64  `json:"risk_score"`
	Tier          string   `json:"tier"`
	SLADays       int      `json:"sla_days"`
	LikelyFP      bool     `json:"likely_false_positive"`
	FPConfidence  string   `json:"fp_confidence"`
	FPReasons     []string `json:"fp_reasons,omitempty"`
	RiskRationale []string `json:"risk_rationale,omitempty"`
}
