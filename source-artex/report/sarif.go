package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool       sarifTool        `json:"tool"`
	Properties map[string]any   `json:"properties,omitempty"`
	Results    []sarifResult    `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []sarifRule `json:"rules,omitempty"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	ShortDescription sarifMessage   `json:"shortDescription"`
	Help             *sarifMessage  `json:"help,omitempty"`
	Properties       map[string]any `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation struct {
		ArtifactLocation struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
	} `json:"physicalLocation"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

func sarifLevel(severity string) string {
	switch strings.ToLower(severity) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}

func defaultSecuritySeverity(f *db.DBFinding) string {
	if f.CVSSScore > 0 {
		return fmt.Sprintf("%.1f", f.CVSSScore)
	}
	switch strings.ToLower(f.Severity) {
	case "critical":
		return "9.5"
	case "high":
		return "7.5"
	case "medium":
		return "5.0"
	case "low":
		return "2.5"
	default:
		return "0.0"
	}
}

func locURI(locs []sarifLocation) string {
	if len(locs) == 0 {
		return ""
	}
	return locs[0].PhysicalLocation.ArtifactLocation.URI
}

// FindingsSARIF exports findings as SARIF 2.1.0 JSON with automatic secret redaction.
func FindingsSARIF(fs []*db.DBFinding, generatedAt time.Time) ([]byte, error) {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	seenRules := map[string]bool{}
	rules := make([]sarifRule, 0)
	results := make([]sarifResult, 0, len(items))

	for _, f := range items {
		ruleID := strings.TrimSpace(f.CWEID)
		if ruleID == "" {
			ruleID = strings.TrimSpace(f.VulnClass)
		}
		if ruleID == "" {
			ruleID = fmt.Sprintf("ARTEX-F%d", f.ID)
		}
		if !seenRules[ruleID] {
			seenRules[ruleID] = true
			tags := []string{"security", "artex"}
			if f.CWEID != "" {
				tags = append(tags, f.CWEID)
			}
			if f.OWASPCategory != "" {
				tags = append(tags, f.OWASPCategory)
			}
			if f.AttackTechnique != "" {
				tags = append(tags, f.AttackTechnique)
			}
			sr := sarifRule{
				ID:               ruleID,
				ShortDescription: sarifMessage{Text: nz(f.VulnClass, ruleID)},
				Properties: map[string]any{
					"tags":              tags,
					"security-severity": defaultSecuritySeverity(f),
				},
			}
			if rem := strings.TrimSpace(f.Remediation); rem != "" {
				sr.Help = &sarifMessage{Text: guard.RedactSecrets(rem)}
			}
			rules = append(rules, sr)
		}
		title := guard.RedactSecrets(findingTitle(f))
		summary := guard.RedactSecrets(strings.TrimSpace(f.Summary))
		text := title
		if summary != "" {
			text = title + " — " + summary
		}
		var locs []sarifLocation
		if len(f.TrafficBindings) > 0 && f.TrafficBindings[0].Snapshot.URL != "" {
			var loc sarifLocation
			loc.PhysicalLocation.ArtifactLocation.URI = f.TrafficBindings[0].Snapshot.URL
			locs = append(locs, loc)
		}
		props := map[string]any{
			"finding_id":         f.ID,
			"severity":           nz(f.Severity, "info"),
			"status":             nz(f.Status, "pending"),
			"verification_state": nz(f.VerificationState, "unverified"),
			"seen_count":         max(1, f.SeenCount),
			"security-severity":  defaultSecuritySeverity(f),
			"task":               f.TaskDescription,
			"created_at":         f.CreatedAt.UTC().Format(time.RFC3339),
		}
		if f.CWEID != "" {
			props["cwe_id"] = f.CWEID
		}
		if f.OWASPCategory != "" {
			props["owasp_category"] = f.OWASPCategory
		}
		if f.CVSSVector != "" {
			props["cvss_vector"] = f.CVSSVector
		}
		if f.AttackTechnique != "" {
			props["attack_technique"] = f.AttackTechnique
		}
		if f.SLADueAt != nil {
			props["sla_due_at"] = f.SLADueAt.UTC().Format(time.RFC3339)
		}
		if len(f.CVEIDs) > 0 {
			props["cve_ids"] = f.CVEIDs
		}
		if f.CVSSV4Score > 0 {
			props["cvss_v4_score"] = f.CVSSV4Score
			props["cvss_v4_vector"] = f.CVSSV4Vector
		}
		if f.EPSSScore > 0 {
			props["epss_score"] = f.EPSSScore
		}
		if f.IsKEV {
			props["is_kev"] = true
		}
		if f.AutumnRiskScore > 0 {
			props["autumn_risk_score"] = f.AutumnRiskScore
			props["autumn_priority_tier"] = f.AutumnPriorityTier
		}
		if f.FixedVersion != "" {
			props["fixed_version"] = f.FixedVersion
		}
		fpSum := sha256.Sum256([]byte(strings.Join([]string{
			ruleID,
			strings.ToLower(strings.TrimSpace(title)),
			strings.ToLower(strings.TrimSpace(f.Fingerprint)),
			strings.ToLower(strings.TrimSpace(locURI(locs))),
		}, "|")))
		results = append(results, sarifResult{
			RuleID:    ruleID,
			Level:     sarifLevel(f.Severity),
			Message:   sarifMessage{Text: text},
			Locations: locs,
			PartialFingerprints: map[string]string{
				"artexFindingHash/v1":   hex.EncodeToString(fpSum[:]),
				"primaryLocationLineHash": effectiveProofHash(f),
			},
			Properties: props,
		})
	}

	doc := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:  "ARTEX",
						Rules: rules,
					},
				},
				Properties: map[string]any{
					"developer":    "Willy Gailo",
					"generated_at": generatedAt.UTC().Format(time.RFC3339),
				},
				Results: results,
			},
		},
	}
	return json.MarshalIndent(doc, "", "  ")
}
