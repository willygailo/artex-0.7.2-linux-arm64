// Package cveintel provides pure-Go, zero-dependency multi-source CVE intelligence
// (NVD API v2.0, MITRE CVE.org, CISA KEV, OSV.dev, GitHub Security Advisories,
// FIRST EPSS), CVSS v3.1/v4.0 parsing & scoring, CPE 2.3 & version matching,
// false-positive heuristics, and the Autumn composite risk engine.
package cveintel

import (
	"encoding/json"
	"time"
)

// AffectedRange describes a structured affected/fixed version range.
type AffectedRange struct {
	Ecosystem  string `json:"ecosystem,omitempty"`
	Package    string `json:"package,omitempty"`
	CPE        string `json:"cpe,omitempty"`
	Introduced string `json:"introduced,omitempty"`
	Fixed      string `json:"fixed,omitempty"`
	LastAff    string `json:"last_affected,omitempty"`
	Raw        string `json:"raw,omitempty"`
}

// RefLink is a vendor advisory, patch, or technical reference URL.
type RefLink struct {
	URL    string `json:"url"`
	Source string `json:"source,omitempty"`
	Type   string `json:"type,omitempty"`
}

// IntelEntry is the normalized multi-source CVE intelligence model.
type IntelEntry struct {
	CVEID          string          `json:"cve_id"`
	State          string          `json:"state"`
	Title          string          `json:"title"`
	Description    string          `json:"description"`
	CWEIDs         []string        `json:"cwe_ids"`
	CPEURIs        []string        `json:"cpe_uris"`
	Ecosystems     []string        `json:"ecosystems"`
	CVSSV31Vector  string          `json:"cvss_v31_vector"`
	CVSSV31Score   float64         `json:"cvss_v31_score"`
	CVSSV4Vector   string          `json:"cvss_v4_vector"`
	CVSSV4Score    float64         `json:"cvss_v4_score"`
	EPSSScore      float64         `json:"epss_score"`
	EPSSPercentile float64         `json:"epss_percentile"`
	IsKEV          bool            `json:"is_kev"`
	KEVDateAdded   *time.Time      `json:"kev_date_added,omitempty"`
	KEVDueDate     *time.Time      `json:"kev_due_date,omitempty"`
	KEVRansomware  string          `json:"kev_ransomware,omitempty"`
	KEVAction      string          `json:"kev_action,omitempty"`
	AffectedRanges []AffectedRange `json:"affected_ranges"`
	FixedVersions  []string        `json:"fixed_versions"`
	References     []RefLink       `json:"references"`
	Sources        []string        `json:"sources"`
	PublishedAt    *time.Time      `json:"published_at,omitempty"`
	ModifiedAt     *time.Time      `json:"modified_at,omitempty"`
	ZeroDayRisk    bool            `json:"zero_day_risk"`
}

// CVSSResult holds parsed metrics and base score for a CVSS v3.1 or v4.0 vector.
type CVSSResult struct {
	Version   string            `json:"version"` // "3.1" | "4.0"
	Vector    string            `json:"vector"`
	Score     float64           `json:"score"`
	Severity  string            `json:"severity"` // critical | high | medium | low | none
	Estimated bool              `json:"estimated,omitempty"`
	Metrics   map[string]string `json:"metrics,omitempty"`
}

// AutumnRiskInput supplies all inputs for deterministic composite risk scoring.
type AutumnRiskInput struct {
	Severity             string  `json:"severity"`
	CVSSV31Score         float64 `json:"cvss_v31_score"`
	CVSSV4Score          float64 `json:"cvss_v4_score"`
	EPSSScore            float64 `json:"epss_score"`
	EPSSPercentile       float64 `json:"epss_percentile"`
	IsKEV                bool    `json:"is_kev"`
	KEVRansomware        string  `json:"kev_ransomware"`
	Exposure             string  `json:"exposure"`    // external | internal | isolated | unknown
	Criticality          string  `json:"criticality"` // critical | high | medium | low
	ProofGrade           string  `json:"proof_grade"` // strong | moderate | weak
	PatchAvailable       bool    `json:"patch_available"`
	FixedVersion         string  `json:"fixed_version"`
	ZeroDayRisk          bool    `json:"zero_day_risk"`
	CompensatingControls string  `json:"compensating_controls"`
}

// AutumnRiskResult provides the composite 0–100 score, tier, SLA, and explainability breakdown.
type AutumnRiskResult struct {
	Score           float64            `json:"score"`
	Tier            string             `json:"tier"` // P0 | P1 | P2 | P3 | P4
	SeverityLabel   string             `json:"severity_label"`
	CVSSVersionUsed string             `json:"cvss_version_used"`
	SLADays         int                `json:"sla_days"`
	SLAHours        int                `json:"sla_hours"`
	ZeroDayRisk     bool               `json:"zero_day_risk"`
	Breakdown       map[string]float64 `json:"breakdown"`
	Rationale       []string           `json:"rationale"`
}

// FalsePositiveInput drives non-destructive false-positive analysis (feature 52).
type FalsePositiveInput struct {
	InstalledVersion string `json:"installed_version"`
	FixedVersion     string `json:"fixed_version"`
	Ecosystem        string `json:"ecosystem"`
	BackportStatus   string `json:"backport_status"`
	Exposure         string `json:"exposure"`
	ProofGrade       string `json:"proof_grade"`
	Reachable        *bool  `json:"reachable,omitempty"`
}

// FalsePositiveAnalysis summarizes likely false-positive indicators.
type FalsePositiveAnalysis struct {
	LikelyFalsePositive bool     `json:"likely_false_positive"`
	Confidence          string   `json:"confidence"` // high | medium | low
	Reasons             []string `json:"reasons"`
}

// RawJSON marshals v to json.RawMessage safely.
func RawJSON(v any, fallback string) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil || len(b) == 0 || string(b) == "null" {
		return json.RawMessage(fallback)
	}
	return json.RawMessage(b)
}
