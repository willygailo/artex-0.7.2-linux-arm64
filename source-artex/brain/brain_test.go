package brain

import (
	"testing"
)

func TestSanitizeDocumentRedactsAndValidates(t *testing.T) {
	_, err := SanitizeDocument(KBDocument{SourceType: "exploit", SourceKey: "X", Title: "T", Body: "B"})
	if err == nil {
		t.Fatal("expected unsupported source_type to be rejected")
	}

	fakeTok := "ghp_" + "1234567890abcdefghijklmnop"
	doc, err := SanitizeDocument(KBDocument{
		SourceType: "verified_fix",
		SourceKey:  "FIX-001",
		Title:      "Rotate leaked token",
		Body:       "Found " + fakeTok + " in config; rotate immediately.",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if doc.Body == "Found "+fakeTok+" in config; rotate immediately." {
		t.Fatal("expected secret redaction in KB body")
	}
}

func TestCorrelateAndCitations(t *testing.T) {
	reachable := true
	res := CorrelateAssetAdvisory(
		AssetCandidate{ID: 1, Name: "edge-api", Ecosystem: "Go", InstalledVersion: "1.22.0", Exposure: "external", Criticality: "critical", Reachable: &reachable},
		AdvisoryInput{CVEID: "CVE-2026-12345", Severity: "critical", CVSSV31Score: 9.8, EPSSScore: 0.92, IsKEV: true, FixedVersion: "1.22.5", PatchAvailable: true},
	)
	if res.Tier != "P0" && res.Tier != "P1" {
		t.Fatalf("expected P0/P1 for external critical KEV, got %+v", res)
	}
	if res.LikelyFP {
		t.Fatalf("expected vulnerable reachable asset not to be marked FP: %+v", res)
	}

	validHash := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	cites := ExtractCitations(
		"Verified CVE-2026-12345 and CVE-2026-99999 with blob "+validHash,
		map[string]bool{"CVE-2026-12345": true},
		map[string]bool{validHash: true},
	)
	if len(cites) != 3 {
		t.Fatalf("expected 3 citations, got %+v", cites)
	}
	if cov := CitationCoverage(cites); cov < 0.65 || cov > 0.67 {
		t.Fatalf("expected ~0.667 coverage, got %f", cov)
	}
}
