package report

import (
	"fmt"
	"html"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

// FinalCVEReportMarkdown renders the complete Final CVE Assessment Report (feature 100)
// including CVSS v3.1 vs v4.0 vs EPSS vs Autumn Risk Matrix (feature 82),
// ecosystem breakdown (85-99), KEV/zero-day alerts, and remediation roadmap (83).
func FinalCVEReportMarkdown(fs []*db.DBFinding, meta TaskReportMeta) string {
	counts := ComputeTaskReportCounts(fs)
	scorecard := BuildHardeningScorecard(fs)
	verified, weak := splitFindingsByProof(fs)

	var b strings.Builder
	fmt.Fprintf(&b, "# %s — Final CVE Assessment Report\n\n", nz(meta.TaskTitle, "ARTEX"))
	b.WriteString("> **FINAL CVE ASSESSMENT REPORT — AUTHORIZED DEFENSIVE ENGAGEMENT**\n\n")
	b.WriteString("- **Platform**: ARTEX (Developer: Willy Gailo)\n")
	if meta.RoEClient != "" || meta.RoERef != "" {
		fmt.Fprintf(&b, "- **Authorization / RoE**: Client=%s | Ref=%s | Profile=%s\n", nz(meta.RoEClient, "—"), nz(meta.RoERef, "—"), nz(meta.RoEProfile, "standard"))
	}
	fmt.Fprintf(&b, "- **Generated at**: %s\n", meta.GeneratedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- **Hardening Score (10 Domains)**: %d/100\n", scorecard.Score)
	fmt.Fprintf(&b, "- **CISA KEV Active Exploited**: %d | **EPSS >= 0.70**: %d | **Zero-Day / Unpatched**: %d | **SLA Overdue**: %d\n\n",
		counts.KEVCount, counts.EPSSHighCount, counts.ZeroDayCount, counts.SLAOverdueCount)

	b.WriteString("## 1. Executive Summary & Autumn Priority Breakdown\n\n")
	b.WriteString("| Metric | Count |\n| --- | :---: |\n")
	fmt.Fprintf(&b, "| Proof-Backed Findings | %d |\n", counts.Total)
	fmt.Fprintf(&b, "| P0 (Critical / KEV) | %d |\n", counts.P0Count)
	fmt.Fprintf(&b, "| P1 (High) | %d |\n", counts.P1Count)
	fmt.Fprintf(&b, "| Critical / High / Medium / Low | %d / %d / %d / %d |\n", counts.Critical, counts.High, counts.Medium, counts.Low)
	fmt.Fprintf(&b, "| Unverified / Weak-Proof Leads | %d |\n\n", counts.UnverifiedLeads)

	b.WriteString("## 2. CVSS v3.1 vs CVSS v4.0 vs EPSS vs Autumn Risk Matrix\n\n")
	b.WriteString("| Finding | CVEs | Ecosystem | CVSS v3.1 | CVSS v4.0 | EPSS | KEV | Autumn Score | Tier | Fixed Version |\n")
	b.WriteString("| --- | --- | --- | :---: | :---: | :---: | :---: | :---: | :---: | --- |\n")
	for _, f := range verified {
		cves := strings.Join(f.CVEIDs, ", ")
		if cves == "" {
			cves = "—"
		}
		kev := "No"
		if f.IsKEV {
			kev = "YES"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %.1f | %.1f | %.2f%% | %s | %.1f | %s | %s |\n",
			guard.RedactSecrets(findingTitle(f)), cves, nz(f.Ecosystem, "—"),
			f.CVSSScore, f.CVSSV4Score, f.EPSSScore*100.0, kev,
			f.AutumnRiskScore, nz(f.AutumnPriorityTier, "—"), nz(f.FixedVersion, "Unpatched"))
	}
	b.WriteString("\n")

	b.WriteString("## 3. Ecosystem Summary\n\n")
	ecoCount := map[string]int{}
	for _, f := range verified {
		eco := nz(f.Ecosystem, "unclassified")
		ecoCount[eco]++
	}
	for eco, n := range ecoCount {
		fmt.Fprintf(&b, "- **%s**: %d finding(s)\n", eco, n)
	}
	b.WriteString("\n")

	b.WriteString(HardeningChecklistMarkdown(scorecard))

	b.WriteString("## 4. Remediation Roadmap\n\n")
	b.WriteString("- **0–48 Hours (CISA KEV)**: Patch or isolate actively exploited KEV findings immediately.\n")
	b.WriteString("- **0–7 Days (P0 / Critical)**: Apply vendor patches, pinned upgrades, or WAF/ACL compensating controls.\n")
	b.WriteString("- **7–14 Days (P1 / High)**: Remediate, record owner/ticket, and execute `poc_retest_cmd`.\n")
	b.WriteString("- **14–30 Days (P2 / Medium)** & **30–90 Days (P3 / Low)**: Track in `remediation_records` and validate via SBOM diff.\n\n")

	b.WriteString("## 5. Detailed CVE Technical Documentation\n\n")
	for i, f := range verified {
		writeFindingMarkdownSection(&b, i+1, f)
	}

	if meta.IncludeUnverified && len(weak) > 0 {
		b.WriteString("## Appendix: Unverified Leads & False-Positive Review Queue\n\n")
		for i, f := range weak {
			writeFindingMarkdownSection(&b, i+1, f)
		}
	}
	return b.String()
}

// FinalCVEReportHTML renders a self-contained, printable zero-CDN Final CVE Assessment Report HTML.
func FinalCVEReportHTML(fs []*db.DBFinding, meta TaskReportMeta) string {
	counts := ComputeTaskReportCounts(fs)
	scorecard := BuildHardeningScorecard(fs)
	verified, weak := splitFindingsByProof(fs)

	var b strings.Builder
	b.WriteString(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">`)
	b.WriteString(`<title>ARTEX Final CVE Assessment Report</title><style>
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:1120px;margin:0 auto;padding:32px 24px;color:#0f172a;line-height:1.5;background:#fff}
header{border-bottom:2px solid #0f172a;padding-bottom:14px;margin-bottom:20px}
.banner{display:inline-block;padding:4px 10px;border-radius:6px;font-size:11px;font-weight:700;background:#7c2d12;color:#fff}
.grid{display:grid;grid-template-columns:repeat(6,1fr);gap:10px;margin:16px 0 22px}
.kpi{border:1px solid #e2e8f0;border-radius:8px;padding:10px 12px}.kpi .n{font-size:22px;font-weight:700}
table{width:100%;border-collapse:collapse;margin:12px 0 22px;font-size:12.5px}
th,td{border:1px solid #e2e8f0;padding:7px 9px;text-align:left;vertical-align:top}th{background:#f8fafc}
.kev{display:inline-block;padding:1px 6px;border-radius:4px;font-size:10px;font-weight:700;background:#be123c;color:#fff}
.card{border:1px solid #e2e8f0;border-radius:8px;padding:14px 16px;margin-bottom:14px;page-break-inside:avoid}
pre{background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px;padding:8px 10px;font-size:11.5px;white-space:pre-wrap;word-break:break-word}
</style></head><body>`)
	fmt.Fprintf(&b, `<header><span class="banner">FINAL CVE ASSESSMENT REPORT</span><h1>%s</h1>`, html.EscapeString(nz(meta.TaskTitle, "ARTEX Final CVE Assessment Report")))
	fmt.Fprintf(&b, `<p style="color:#475569;font-size:13px"><strong>Platform:</strong> ARTEX (Developer: Willy Gailo) &middot; <strong>Generated:</strong> %s &middot; <strong>Hardening Score:</strong> %d/100</p></header>`,
		html.EscapeString(meta.GeneratedAt.Format("2006-01-02 15:04:05")), scorecard.Score)

	fmt.Fprintf(&b, `<div class="grid">
<div class="kpi"><div>Confirmed</div><div class="n">%d</div></div>
<div class="kpi"><div>CISA KEV</div><div class="n">%d</div></div>
<div class="kpi"><div>EPSS &ge; 0.70</div><div class="n">%d</div></div>
<div class="kpi"><div>Zero-Day</div><div class="n">%d</div></div>
<div class="kpi"><div>SLA Overdue</div><div class="n">%d</div></div>
<div class="kpi"><div>P0 / P1</div><div class="n">%d / %d</div></div>
</div>`, counts.Total, counts.KEVCount, counts.EPSSHighCount, counts.ZeroDayCount, counts.SLAOverdueCount, counts.P0Count, counts.P1Count)

	b.WriteString(`<h2>CVSS v3.1 vs v4.0 vs EPSS vs Autumn Risk Matrix</h2><table><thead><tr><th>Finding</th><th>CVEs</th><th>Ecosystem</th><th>v3.1</th><th>v4.0</th><th>EPSS</th><th>KEV</th><th>Autumn</th><th>Tier</th><th>Fix</th></tr></thead><tbody>`)
	for _, f := range verified {
		kevCell := "No"
		if f.IsKEV {
			kevCell = `<span class="kev">KEV</span>`
		}
		fmt.Fprintf(&b, `<tr><td>%s</td><td>%s</td><td>%s</td><td>%.1f</td><td>%.1f</td><td>%.2f%%</td><td>%s</td><td>%.1f</td><td>%s</td><td>%s</td></tr>`,
			html.EscapeString(guard.RedactSecrets(findingTitle(f))),
			html.EscapeString(nz(strings.Join(f.CVEIDs, ", "), "—")),
			html.EscapeString(nz(f.Ecosystem, "—")),
			f.CVSSScore, f.CVSSV4Score, f.EPSSScore*100, kevCell,
			f.AutumnRiskScore, html.EscapeString(nz(f.AutumnPriorityTier, "—")),
			html.EscapeString(nz(f.FixedVersion, "Unpatched")))
	}
	b.WriteString(`</tbody></table><h2>Detailed Findings</h2>`)
	for i, f := range verified {
		writeFindingHTMLCard(&b, i+1, f)
	}
	if meta.IncludeUnverified && len(weak) > 0 {
		b.WriteString(`<h2>Appendix: Unverified Leads</h2>`)
		for i, f := range weak {
			writeFindingHTMLCard(&b, i+1, f)
		}
	}
	b.WriteString(`</body></html>`)
	return b.String()
}
