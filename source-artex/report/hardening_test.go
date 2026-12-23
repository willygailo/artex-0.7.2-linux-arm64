package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestHardeningScorecardAndProofFirstReports(t *testing.T) {
	now := time.Date(2026, 12, 22, 17, 15, 0, 0, time.UTC)
	fs := []*db.DBFinding{
		{
			ID:                1,
			Name:              "Missing HSTS Header",
			VulnClass:         "header-misconfig",
			Severity:          "medium",
			Summary:           "Strict-Transport-Security missing on login page.",
			PoCSteps:          "1. Send HEAD request to /login.\n2. Confirm header absent.",
			PoCCommand:        "curl -sI https://app.example.com/login",
			PoCBaseline:       "Expected: Strict-Transport-Security: max-age=31536000; includeSubDomains",
			PoCObserved:       "HTTP/2 200 OK — Strict-Transport-Security header not present (cookie=secret_sess_99)",
			PoCRetestCmd:      "curl -sI https://app.example.com/login | grep -i strict-transport",
			HardeningSnippet:  "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;",
			VerificationState: "confirmed",
			CWEID:             "CWE-319",
			OWASPCategory:     "A05:2021",
			Report:            "Authorization: Bearer topsecrettoken123456",
			TrafficBindings: []db.FindingTrafficBinding{
				{
					ID: 10, Role: "proof",
					Snapshot: db.TrafficEvidenceSnapshot{Method: "GET", URL: "https://app.example.com/login", Status: 200, ReqHash: "reqhash1", RespHash: "resphash1"},
				},
			},
			CreatedAt: now,
		},
		{
			ID:        2,
			Name:      "Unverified Scanner Hint",
			VulnClass: "possible-xss",
			Severity:  "high",
			Summary:   "Needs manual verification.",
			Evidence:  "short",
			CreatedAt: now,
		},
	}

	sc := BuildHardeningScorecard(fs)
	if sc.Score >= 100 || len(sc.Domains) != 10 {
		t.Fatalf("expected reduced score across 10 domains, got score=%d domains=%d", sc.Score, len(sc.Domains))
	}
	cveMD := FinalCVEReportMarkdown(fs, TaskReportMeta{Kind: "cve_final", TaskTitle: "Acme CVE", GeneratedAt: now, IncludeUnverified: true})
	if !strings.Contains(cveMD, "Final CVE Assessment Report") || !strings.Contains(cveMD, "CVSS v3.1 vs CVSS v4.0") {
		t.Fatal("FinalCVEReportMarkdown missing required CVE matrix sections")
	}
	cveHTML := FinalCVEReportHTML(fs, TaskReportMeta{Kind: "cve_final", TaskTitle: "Acme CVE", GeneratedAt: now, IncludeUnverified: true})
	if !strings.Contains(cveHTML, "FINAL CVE ASSESSMENT REPORT") || strings.Contains(cveHTML, "topsecrettoken123456") {
		t.Fatal("FinalCVEReportHTML failed validation or leaked secret")
	}
	counts := ComputeTaskReportCounts(fs)
	if counts.Total != 1 || counts.Medium != 1 || counts.UnverifiedLeads != 1 || counts.StrongProof != 1 {
		t.Fatalf("unexpected counts: %+v", counts)
	}

	meta := TaskReportMeta{
		Kind:              "stopped",
		TaskTitle:         "Acme Web Assessment",
		Goal:              "Assess https://app.example.com",
		RoEClient:         "Acme",
		RoERef:            "SOW-2026-42",
		RoEProfile:        "standard",
		IncludeUnverified: true,
		GeneratedAt:       now,
	}
	htmlOut := TaskReportHTML(fs, meta)
	for _, want := range []string{
		"INTERIM REPORT — STOPPED BY OPERATOR",
		"Hardening Baseline Scorecard",
		"SHA-256",
		"add_header Strict-Transport-Security",
		"Appendix: Unverified / Weak-Proof Leads",
		"ARTEX (Developer: Willy Gailo)",
	} {
		if !strings.Contains(htmlOut, want) {
			t.Fatalf("HTML report missing %q", want)
		}
	}
	if strings.Contains(htmlOut, "topsecrettoken123456") {
		t.Fatal("raw secret leaked into HTML report")
	}

	singleMD := SingleFindingMarkdown(fs[0], now)
	if strings.Contains(singleMD, "topsecrettoken123456") {
		t.Fatal("raw secret leaked into SingleFindingMarkdown report field")
	}
	if !strings.Contains(singleMD, "Reproduce Command") || !strings.Contains(singleMD, "Hardening Snippet") {
		t.Fatal("SingleFindingMarkdown missing PoC / hardening sections")
	}
}

func TestComputeTaskReportCountsAtDeterministicSLA(t *testing.T) {
	base := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	dueBefore := base.Add(-1 * time.Hour)
	dueAfter := base.Add(1 * time.Hour)
	fs := []*db.DBFinding{
		{
			ID: 1, Severity: "high", VerificationState: "confirmed", Status: "open",
			PoCObserved: "HTTP/2 200 OK — verified missing security header on /login",
			SLADueAt:    &dueBefore,
			TrafficBindings: []db.FindingTrafficBinding{
				{ID: 1, Role: "proof", Snapshot: db.TrafficEvidenceSnapshot{ReqHash: "a", RespHash: "b"}},
			},
		},
		{
			ID: 2, Severity: "medium", VerificationState: "confirmed", Status: db.FindingFixed,
			PoCObserved: "HTTP/2 200 OK — verified header remediated during retest",
			SLADueAt:    &dueBefore,
			TrafficBindings: []db.FindingTrafficBinding{
				{ID: 2, Role: "proof", Snapshot: db.TrafficEvidenceSnapshot{ReqHash: "c", RespHash: "d"}},
			},
		},
		{
			ID: 3, Severity: "low", VerificationState: "confirmed", Status: "open",
			PoCObserved: "HTTP/2 200 OK — verified low severity config drift item",
			SLADueAt:    &dueAfter,
			TrafficBindings: []db.FindingTrafficBinding{
				{ID: 3, Role: "proof", Snapshot: db.TrafficEvidenceSnapshot{ReqHash: "e", RespHash: "f"}},
			},
		},
	}

	c := ComputeTaskReportCountsAt(fs, base)
	if c.Total != 3 || c.SLAOverdueCount != 1 {
		t.Fatalf("expected total=3 sla_overdue=1, got %+v", c)
	}
}
