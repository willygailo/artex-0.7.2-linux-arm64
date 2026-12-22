package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestFindingsSARIFValidAndRedacted(t *testing.T) {
	fs := []*db.DBFinding{
		{
			ID:              1,
			Name:            "Exposed AWS Key",
			VulnClass:       "Secret Exposure",
			Severity:        "critical",
			Status:          "confirmed",
			Summary:         "Found AKIAIOSFODNN7EXAMPLE in bundle.js",
			TaskDescription: "Authorized test",
			CreatedAt:       time.Now(),
		},
	}
	blob, err := FindingsSARIF(fs, time.Now())
	if err != nil {
		t.Fatalf("FindingsSARIF error: %v", err)
	}
	if !json.Valid(blob) {
		t.Fatal("SARIF output is not valid JSON")
	}
	out := string(blob)
	if !strings.Contains(out, `"version": "2.1.0"`) || !strings.Contains(out, `"level": "error"`) {
		t.Fatalf("unexpected SARIF content: %s", out)
	}
	if strings.Contains(out, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("secret leaked in SARIF output: %s", out)
	}
}
