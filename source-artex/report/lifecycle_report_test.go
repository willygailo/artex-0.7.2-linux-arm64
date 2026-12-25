package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/surface"
)

func TestTaskReportIncludesExposurePathsAssumptionsAndFallbacks(t *testing.T) {
	meta := TaskReportMeta{
		Kind:              "final",
		TaskTitle:         "Lab Lifecycle Assessment",
		Goal:              "Verify authorized lab target posture",
		IncludeUnverified: true,
		GeneratedAt:       time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC),
		ExposurePaths: []surface.ExposurePath{
			{
				GroupKey:        "root_domain:lab.internal",
				Layers:          []string{"dns", "firewall", "process", "db"},
				LikelihoodScore: 8.5,
				ImpactScore:     9.0,
				RiskScore:       77,
				HasKEV:          true,
				ChokePoint:      "firewall",
				Remediation:     "Restrict origin ingress to edge allowlist",
			},
		},
		TopFixes: []surface.ChokePointFix{
			{
				Layer:       "firewall",
				PathsImpact: 2,
				RiskReduced: 130,
				Priority:    "high",
				Action:      "Enforce strict origin isolation",
			},
		},
		Assumptions: []string{
			"Default port 443 assumed for https://lab.internal",
			"Leak test AKIAIOSFODNN7EXAMPLE must be redacted",
		},
		Fallbacks: []string{
			"HTTP 429 -> pivot to passive DNS discovery",
		},
	}
	fs := []*db.DBFinding{
		{
			ID:                1,
			Name:              "Sample Verified Finding",
			Severity:          "high",
			VerificationState: "confirmed",
			PoCCommand:        "curl -sI https://lab.internal",
			PoCObserved:       "HTTP/1.1 200 OK; missing Strict-Transport-Security header",
		},
	}

	md := TaskReportMarkdown(fs, meta)
	for _, want := range []string{
		"Theoretical Exposure Paths (Ranked by Likelihood × Impact)",
		"root_domain:lab.internal",
		"8.5",
		"9.0",
		"**77**",
		"Top Choke-Point Remediation Actions",
		"130",
		"Assessment Assumptions & Fallback Log",
		"Default port 443 assumed",
		"HTTP 429 -> pivot to passive DNS discovery",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown report missing %q", want)
		}
	}
	if strings.Contains(md, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("expected secret redaction in markdown assumptions")
	}

	htmlBody := TaskReportHTML(fs, meta)
	for _, want := range []string{
		"Theoretical Exposure Paths (Ranked by Likelihood &times; Impact)",
		"root_domain:lab.internal",
		"Top Choke-Point Remediation Actions",
		"Assessment Assumptions &amp; Fallback Log",
		"HTTP 429 -&gt; pivot to passive DNS discovery",
	} {
		if !strings.Contains(htmlBody, want) {
			t.Fatalf("HTML report missing %q", want)
		}
	}
	if strings.Contains(htmlBody, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("expected secret redaction in HTML assumptions")
	}
}
