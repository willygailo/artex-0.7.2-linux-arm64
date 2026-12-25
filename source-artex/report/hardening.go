package report

import (
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/hardening"
	"github.com/Autumn-27/artex/surface"
)

// TaskReportMeta supplies context for on-demand, paused/stopped, and final report snapshots.
type TaskReportMeta struct {
	Kind              string // live | paused | stopped | final
	TaskTitle         string
	Goal              string
	TaskStatus        string
	RoEClient         string
	RoERef            string
	RoEProfile        string
	IncludeUnverified bool
	GeneratedAt       time.Time
	ExposurePaths     []surface.ExposurePath
	TopFixes          []surface.ChokePointFix
	Assumptions       []string
	Fallbacks         []string
}

// HardeningDomainScore summarizes posture for one enterprise security domain.
type HardeningDomainScore struct {
	Domain         string `json:"domain"`
	Status         string `json:"status"` // critical_gap | needs_hardening | pass
	StatusLabel    string `json:"status_label"`
	FindingsCount  int    `json:"findings_count"`
	HighestSev     string `json:"highest_severity,omitempty"`
	Recommendation string `json:"recommendation"`
}

// HardeningScorecard aggregates the enterprise hardening baseline score across loaded policy domains.
type HardeningScorecard struct {
	Score   int                    `json:"score"`
	Domains []HardeningDomainScore `json:"domains"`
}

type domainMatcher struct {
	name string
	keys []string
	rec  string
}

var hardeningDomains = []domainMatcher{
	{
		name: "TLS & Transport",
		keys: []string{"tls", "ssl", "https", "hsts", "cipher", "certificate", "cert", "mixed content"},
		rec:  "Enforce TLS 1.2/1.3, modern AEAD ciphers, valid certs, and HSTS with preload.",
	},
	{
		name: "HTTP / CORS / CSP Headers",
		keys: []string{"cors", "csp", "header", "x-frame", "clickjack", "cookie", "samesite", "httponly", "referrer"},
		rec:  "Set strict CSP (avoid unsafe-inline/eval), HSTS, X-Content-Type-Options, exact CORS origins, and Secure/HttpOnly/SameSite cookies.",
	},
	{
		name: "Auth, Session & SSO",
		keys: []string{"auth", "oauth", "oidc", "saml", "sso", "jwt", "session", "login", "pkce", "idor", "bola", "rbac", "privilege"},
		rec:  "Enforce strict redirect_uri + PKCE + state/nonce, rotate sessions on login, invalidate on logout, and verify server-side authorization.",
	},
	{
		name: "API, GraphQL & Realtime",
		keys: []string{"api", "graphql", "introspection", "websocket", "cswsh", "grpc", "openapi", "swagger", "rest"},
		rec:  "Disable unneeded introspection/reflection, enforce Origin checks on WS, rate-limit queries, and validate per-object access control.",
	},
	{
		name: "DNS & Email Security",
		keys: []string{"dns", "spf", "dmarc", "dkim", "axfr", "dnssec", "caa", "subdomain takeover", "cname"},
		rec:  "Disable AXFR, enable DNSSEC, publish strict SPF/DMARC (p=reject)/DKIM/CAA, and clean dangling CNAME records.",
	},
	{
		name: "Cloud, Edge & WAF",
		keys: []string{"s3", "gcs", "azure", "bucket", "storage", "cdn", "waf", "origin", "cache-control", "cloudfront", "cloudflare"},
		rec:  "Enable public access blocks, lock origin servers to CDN IPs/mTLS, and apply no-store cache headers on authenticated routes.",
	},
	{
		name: "Secrets Hygiene",
		keys: []string{"secret", "credential", "api key", "token", "private key", ".env", "password", "leak", "gitleaks", "trufflehog"},
		rec:  "Rotate exposed credentials immediately, purge from git/bundles, and enable pre-commit/CI secret scanning.",
	},
	{
		name: "Supply-Chain, IaC & K8s",
		keys: []string{"sbom", "dependency", "trivy", "syft", "semgrep", "checkov", "terraform", "kubernetes", "k8s", "docker", "container", "ci/cd", "workflow", "github actions"},
		rec:  "Pin dependencies and CI action SHAs, run non-root containers, enforce least-privilege IAM/RBAC, and verify SBOM provenance.",
	},
	{
		name: "CVE Patch & KEV Hygiene",
		keys: []string{"cve-", "kev", "epss", "zero-day", "unpatched", "outdated", "end-of-life", "eol"},
		rec:  "Patch CISA KEV CVEs within 48h, remediate Autumn P0/P1 findings within SLA, verify distro backports, and apply compensating controls.",
	},
	{
		name: "Endpoint, Network & Firmware Posture",
		keys: []string{"firmware", "router", "firewall", "vpn", "switch", "snmp", "android", "windows", "mssql", "postgres", "mysql", "redis", "mongodb"},
		rec:  "Track vendor PSIRT/MSRC/Android security bulletins, restrict management planes, isolate legacy firmware, and enforce least-privilege access.",
	},
}

func matchesDomain(f *db.DBFinding, keys []string) bool {
	hay := strings.ToLower(f.VulnClass + " " + f.Name + " " + f.Summary + " " + f.OWASPCategory + " " + f.CWEID)
	for _, k := range keys {
		if strings.Contains(hay, k) {
			return true
		}
	}
	return false
}

func effectiveHardeningDomains() []domainMatcher {
	packs, err := hardening.LoadPolicies(hardening.ResolvePoliciesDir())
	if err != nil || len(packs) == 0 {
		return hardeningDomains
	}
	out := make([]domainMatcher, 0, len(packs))
	for _, p := range packs {
		kwSeen := map[string]bool{}
		var keys []string
		rec := ""
		for _, c := range p.Controls {
			if rec == "" && strings.TrimSpace(c.Remediation) != "" {
				rec = strings.TrimSpace(c.Remediation)
			}
			for _, kw := range c.Keywords {
				k := strings.ToLower(strings.TrimSpace(kw))
				if k != "" && !kwSeen[k] {
					kwSeen[k] = true
					keys = append(keys, k)
				}
			}
		}
		if len(keys) == 0 {
			continue
		}
		if rec == "" {
			rec = "Review and harden controls defined in policy pack " + p.Slug + "."
		}
		out = append(out, domainMatcher{name: p.Domain, keys: keys, rec: rec})
	}
	if len(out) == 0 {
		return hardeningDomains
	}
	return out
}

// BuildHardeningScorecard computes a deterministic 0–100 hardening baseline score
// across enterprise policy domains loaded from policies/hardening/*.yaml (falling
// back to the built-in 10-domain list when policy files are unavailable).
func BuildHardeningScorecard(fs []*db.DBFinding) HardeningScorecard {
	activeDomains := effectiveHardeningDomains()
	domains := make([]HardeningDomainScore, 0, len(activeDomains))
	score := 100

	for _, dm := range activeDomains {
		ds := HardeningDomainScore{
			Domain:         dm.name,
			Status:         "pass",
			StatusLabel:    "Pass / No Confirmed Issues",
			Recommendation: dm.rec,
		}
		hiRank := 0
		for _, f := range fs {
			if effectiveProofGrade(f) == db.ProofGradeWeak {
				continue
			}
			if !matchesDomain(f, dm.keys) {
				continue
			}
			ds.FindingsCount++
			r := db.SeverityRank(f.Severity)
			if r > hiRank {
				hiRank = r
				ds.HighestSev = strings.ToLower(f.Severity)
			}
		}
		switch {
		case hiRank >= 3: // critical or high
			ds.Status = "critical_gap"
			ds.StatusLabel = "Critical Gap"
			if hiRank == 4 {
				score -= 18
			} else {
				score -= 12
			}
		case hiRank > 0: // medium or low
			ds.Status = "needs_hardening"
			ds.StatusLabel = "Needs Hardening"
			if hiRank == 2 {
				score -= 7
			} else {
				score -= 3
			}
		}
		domains = append(domains, ds)
	}
	if score < 0 {
		score = 0
	}
	return HardeningScorecard{Score: score, Domains: domains}
}

func effectiveProofGrade(f *db.DBFinding) string {
	if g := strings.ToLower(strings.TrimSpace(f.ProofGrade)); g == db.ProofGradeStrong || g == db.ProofGradeModerate || g == db.ProofGradeWeak {
		// Re-check dynamically when traffic bindings are loaded so bound snapshots always upgrade accurately.
		computed := db.ComputeProofGrade(f)
		if computed == db.ProofGradeStrong || (computed == db.ProofGradeModerate && g == db.ProofGradeWeak) {
			return computed
		}
		return g
	}
	return db.ComputeProofGrade(f)
}

func effectiveProofHash(f *db.DBFinding) string {
	if len(f.TrafficBindings) > 0 || strings.TrimSpace(f.ProofHash) == "" {
		return db.ComputeProofHash(f)
	}
	return f.ProofHash
}

// ComputeTaskReportCounts builds summary counts and proof quality metrics using time.Now().
// Weak-proof items are counted under UnverifiedLeads & WeakProof rather than inflating confirmed C/H/M/L totals.
func ComputeTaskReportCounts(fs []*db.DBFinding) db.TaskReportCounts {
	return ComputeTaskReportCountsAt(fs, time.Now())
}

// ComputeTaskReportCountsAt builds summary counts and proof quality metrics
// evaluated against a caller-supplied timestamp for deterministic SLA checks.
func ComputeTaskReportCountsAt(fs []*db.DBFinding, now time.Time) db.TaskReportCounts {
	var c db.TaskReportCounts
	for _, f := range fs {
		g := effectiveProofGrade(f)
		switch g {
		case db.ProofGradeStrong:
			c.StrongProof++
		case db.ProofGradeModerate:
			c.ModerateProof++
		default:
			c.WeakProof++
			c.UnverifiedLeads++
			continue
		}
		c.Total++
		if f.IsKEV {
			c.KEVCount++
		}
		if f.EPSSScore >= 0.70 {
			c.EPSSHighCount++
		}
		if f.ZeroDayRisk {
			c.ZeroDayCount++
		}
		if f.SLADueAt != nil && f.SLADueAt.Before(now) && f.Status != db.FindingFixed && f.Status != db.FindingResolved && f.Status != db.FindingFalsePositive && f.Status != db.FindingIgnored && f.Status != db.FindingDuplicate && f.Status != db.FindingRiskAccepted {
			c.SLAOverdueCount++
		}
		switch strings.ToUpper(strings.TrimSpace(f.AutumnPriorityTier)) {
		case "P0":
			c.P0Count++
		case "P1":
			c.P1Count++
		}
		switch strings.ToLower(f.Severity) {
		case "critical":
			c.Critical++
		case "high":
			c.High++
		case "medium":
			c.Medium++
		case "low":
			c.Low++
		}
	}
	return c
}

func splitFindingsByProof(fs []*db.DBFinding) (verified, weak []*db.DBFinding) {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)
	for _, f := range items {
		if effectiveProofGrade(f) == db.ProofGradeWeak {
			weak = append(weak, f)
		} else {
			verified = append(verified, f)
		}
	}
	return verified, weak
}

// HardeningChecklistMarkdown renders the 10-domain hardening scorecard as Markdown.
func HardeningChecklistMarkdown(sc HardeningScorecard) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# ARTEX Hardening Baseline Checklist (Score: %d/100)\n\n", sc.Score)
	b.WriteString("| Domain | Status | Confirmed Findings | Highest Severity | Recommended Hardening |\n")
	b.WriteString("| --- | --- | :---: | :---: | --- |\n")
	for _, d := range sc.Domains {
		fmt.Fprintf(&b, "| %s | %s | %d | %s | %s |\n",
			d.Domain, d.StatusLabel, d.FindingsCount, nz(strings.ToUpper(d.HighestSev), "—"), d.Recommendation)
	}
	b.WriteString("\n")
	return b.String()
}

func kindBannerText(kind string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "paused":
		return "INTERIM REPORT — PAUSED BY OPERATOR"
	case "stopped":
		return "INTERIM REPORT — STOPPED BY OPERATOR"
	case "final":
		return "FINAL ASSESSMENT REPORT"
	case "cve_final":
		return "FINAL CVE ASSESSMENT REPORT"
	default:
		return "LIVE SNAPSHOT — ASSESSMENT IN PROGRESS"
	}
}
