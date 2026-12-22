package report

import (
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
	ID               string       `json:"id"`
	ShortDescription sarifMessage `json:"shortDescription"`
}

type sarifResult struct {
	RuleID     string         `json:"ruleId"`
	Level      string         `json:"level"`
	Message    sarifMessage   `json:"message"`
	Properties map[string]any `json:"properties,omitempty"`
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

// FindingsSARIF exports findings as SARIF 2.1.0 JSON with automatic secret redaction.
func FindingsSARIF(fs []*db.DBFinding, generatedAt time.Time) ([]byte, error) {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	seenRules := map[string]bool{}
	rules := make([]sarifRule, 0)
	results := make([]sarifResult, 0, len(items))

	for _, f := range items {
		ruleID := strings.TrimSpace(f.VulnClass)
		if ruleID == "" {
			ruleID = fmt.Sprintf("ARTEX-F%d", f.ID)
		}
		if !seenRules[ruleID] {
			seenRules[ruleID] = true
			rules = append(rules, sarifRule{
				ID:               ruleID,
				ShortDescription: sarifMessage{Text: ruleID},
			})
		}
		title := guard.RedactSecrets(findingTitle(f))
		summary := guard.RedactSecrets(strings.TrimSpace(f.Summary))
		text := title
		if summary != "" {
			text = title + " — " + summary
		}
		results = append(results, sarifResult{
			RuleID:  ruleID,
			Level:   sarifLevel(f.Severity),
			Message: sarifMessage{Text: text},
			Properties: map[string]any{
				"finding_id": f.ID,
				"severity":   nz(f.Severity, "info"),
				"status":     nz(f.Status, "pending"),
				"seen_count": max(1, f.SeenCount),
				"task":       f.TaskDescription,
				"created_at": f.CreatedAt.UTC().Format(time.RFC3339),
			},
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
