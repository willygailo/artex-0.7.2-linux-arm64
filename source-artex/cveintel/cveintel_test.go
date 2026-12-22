package cveintel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseCVSSV31AndV40(t *testing.T) {
	r31, err := ParseCVSS("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 0)
	if err != nil {
		t.Fatalf("v3.1 parse failed: %v", err)
	}
	if r31.Score != 10.0 || r31.Severity != "critical" {
		t.Fatalf("expected 10.0 critical, got %.1f %s", r31.Score, r31.Severity)
	}

	r31Med, err := ParseCVSS("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", 0)
	if err != nil {
		t.Fatalf("v3.1 med failed: %v", err)
	}
	if r31Med.Score != 4.3 || r31Med.Severity != "medium" {
		t.Fatalf("expected 4.3 medium, got %.1f %s", r31Med.Score, r31Med.Severity)
	}

	r40, err := ParseCVSS("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 9.9)
	if err != nil {
		t.Fatalf("v4.0 parse failed: %v", err)
	}
	if r40.Score != 9.9 || r40.Estimated {
		t.Fatalf("expected official 9.9 non-estimated, got %.1f est=%v", r40.Score, r40.Estimated)
	}
}

func TestScoreAutumnRiskKEVAndControls(t *testing.T) {
	kev := ScoreAutumnRisk(AutumnRiskInput{
		CVSSV4Score:   7.5,
		EPSSScore:     0.85,
		IsKEV:         true,
		KEVRansomware: "Known",
		Exposure:      "external",
		Criticality:   "critical",
		ProofGrade:    "weak",
	})
	if kev.Tier != "P0" || kev.SLAHours != 48 || kev.Score < 85 {
		t.Fatalf("expected P0/48h/>=85 for KEV, got %+v", kev)
	}

	mit := ScoreAutumnRisk(AutumnRiskInput{
		CVSSV31Score:         6.5,
		EPSSScore:            0.10,
		Exposure:             "internal",
		Criticality:          "medium",
		PatchAvailable:       true,
		FixedVersion:         "2.0.1",
		ProofGrade:           "strong",
		CompensatingControls: "WAF virtual patch + network ACL",
	})
	if mit.Tier != "P2" && mit.Tier != "P3" {
		t.Fatalf("expected P2/P3 mitigated score, got %+v", mit)
	}
}

func TestCPEAndVersionMatching(t *testing.T) {
	if !MatchesCPE("cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*", "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*") {
		t.Fatal("expected CPE wildcard match")
	}
	eco, name, ver, ok := ParsePURL("pkg:pypi/requests@2.31.0")
	if !ok || eco != "PyPI" || name != "requests" || ver != "2.31.0" {
		t.Fatalf("unexpected PURL parse: %s %s %s %v", eco, name, ver, ok)
	}
	if !IsVersionAffected("1.24.0", AffectedRange{Introduced: "1.20.0", Fixed: "1.24.1"}) {
		t.Fatal("expected 1.24.0 to be affected")
	}
	if IsVersionAffected("1.24.1", AffectedRange{Introduced: "1.20.0", Fixed: "1.24.1"}) {
		t.Fatal("expected 1.24.1 to be fixed")
	}
	fp := AnalyzeFalsePositive(FalsePositiveInput{InstalledVersion: "2.32.0", FixedVersion: "2.31.0"})
	if !fp.LikelyFalsePositive || fp.Confidence != "high" {
		t.Fatalf("expected high-confidence false positive, got %+v", fp)
	}
}

func TestMockUpstreamFeeds(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/nvd"):
			_, _ = w.Write([]byte(`{"vulnerabilities":[{"cve":{"id":"CVE-2026-0001","vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"Sample vuln"}],"metrics":{"cvssMetricV31":[{"cvssData":{"vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","baseScore":9.8}}]},"weaknesses":[{"description":[{"value":"CWE-78"}]}],"configurations":[{"nodes":[{"cpeMatch":[{"criteria":"cpe:2.3:a:example:app:*:*:*:*:*:*:*:*","versionEndExcluding":"2.0.0"}]}]}]}}]}`))
		case strings.Contains(r.URL.Path, "/cveorg"):
			_, _ = w.Write([]byte(`{"cveMetadata":{"cveId":"CVE-2026-0001","state":"PUBLISHED"},"containers":{"cna":{"title":"Example Title","descriptions":[{"lang":"en","value":"Longer CNA description text"}],"metrics":[{"cvssV4_0":{"vectorString":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N","baseScore":9.3}}]}}}`))
		case strings.Contains(r.URL.Path, "/ghsa"):
			_, _ = w.Write([]byte(`[{"ghsa_id":"GHSA-aaaa-bbbb-cccc","cve_id":"CVE-2026-0001","summary":"GHSA Summary","html_url":"https://github.com/advisories/GHSA-aaaa-bbbb-cccc","cwes":[{"cwe_id":"CWE-78"}],"vulnerabilities":[{"package":{"ecosystem":"pip","name":"examplepkg"},"first_patched_version":"2.0.0"}]}]`))
		case strings.Contains(r.URL.Path, "/epss"):
			_, _ = w.Write([]byte(`{"data":[{"cve":"CVE-2026-0001","epss":"0.91234","percentile":"0.99100"}]}`))
		case strings.Contains(r.URL.Path, "/osv/query"):
			_, _ = w.Write([]byte(`{"vulns":[{"id":"PYSEC-2026-1","aliases":["CVE-2026-0001"],"summary":"OSV sample","affected":[{"package":{"ecosystem":"PyPI","name":"examplepkg"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"2.0.0"}]}]}]}]}`))
		case strings.Contains(r.URL.Path, "/kev"):
			_, _ = w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2026-0001","vulnerabilityName":"Sample KEV","dateAdded":"2026-01-10","dueDate":"2026-01-24","knownRansomwareCampaignUse":"Known","requiredAction":"Patch"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	svc := NewService(nil, Config{
		Online:      true,
		NVDBaseURL:  srv.URL + "/nvd",
		CVEOrgBase:  srv.URL + "/cveorg",
		GHSABaseURL: srv.URL + "/ghsa",
		EPSSBaseURL: srv.URL + "/epss",
		OSVBaseURL:  srv.URL + "/osv",
		KEVURL:      srv.URL + "/kev",
		HTTPClient:  srv.Client(),
	})

	entry, warnings, err := svc.LookupCVE(context.Background(), "CVE-2026-0001", true)
	if err != nil {
		t.Fatalf("LookupCVE failed: %v warnings=%v", err, warnings)
	}
	if entry.CVSSV31Score != 9.8 || entry.CVSSV4Score != 9.3 || entry.EPSSScore < 0.91 {
		t.Fatalf("unexpected merged scores: %+v", entry)
	}
	if len(entry.FixedVersions) == 0 || entry.FixedVersions[0] != "2.0.0" {
		t.Fatalf("expected fixed version 2.0.0, got %v", entry.FixedVersions)
	}
	osvRes, err := svc.QueryOSV(context.Background(), "pypi", "examplepkg", "1.0.0", "")
	if err != nil || len(osvRes) != 1 || osvRes[0].CVEID != "CVE-2026-0001" {
		t.Fatalf("unexpected OSV query result: %v %+v", err, osvRes)
	}
	kevCount, err := svc.SyncKEV(context.Background())
	if err != nil || kevCount != 1 {
		t.Fatalf("expected 1 KEV synced, got %d err=%v", kevCount, err)
	}
	// Offline gate check
	off := NewService(nil, Config{Online: false})
	if _, _, err := off.LookupCVE(context.Background(), "CVE-2026-9999", false); err == nil {
		t.Fatal("expected error in offline mode for uncached CVE")
	}
	if ids := ExtractCVEIDs("Found cve-2024-3094 and CVE-2021-44228!"); len(ids) != 2 {
		t.Fatalf("expected 2 CVE IDs extracted, got %v", ids)
	}
}
