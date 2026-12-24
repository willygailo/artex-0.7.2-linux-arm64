package report

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestFindingsSARIFIncludesPartialFingerprints(t *testing.T) {
	fs := []*db.DBFinding{
		{
			ID:                1,
			Name:              "Missing HSTS",
			VulnClass:         "tls",
			CWEID:             "CWE-319",
			Severity:          "medium",
			VerificationState: "confirmed",
			PoCCommand:        "curl -sI https://app.example.com/",
			PoCObserved:       "HTTP/1.1 200 OK without Strict-Transport-Security header",
			CreatedAt:         time.Unix(1700000000, 0).UTC(),
		},
	}
	raw, err := FindingsSARIF(fs, time.Unix(1700000000, 0).UTC())
	if err != nil {
		t.Fatalf("FindingsSARIF: %v", err)
	}
	var doc struct {
		Runs []struct {
			Results []struct {
				PartialFingerprints map[string]string `json:"partialFingerprints"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal sarif: %v", err)
	}
	fp := doc.Runs[0].Results[0].PartialFingerprints
	if len(fp["artexFindingHash/v1"]) != 64 || len(fp["primaryLocationLineHash"]) != 64 {
		t.Fatalf("expected 64-char partialFingerprints, got %+v", fp)
	}
}
