package report

import (
	"fmt"
	"html"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

// FindingsHTML renders a self-contained, printable (print-to-PDF) executive HTML
// report with zero external CDN dependencies, HTML escaping, and secret redaction.
func FindingsHTML(fs []*db.DBFinding, generatedAt time.Time) string {
	return TaskReportHTML(fs, TaskReportMeta{
		Kind:              "final",
		IncludeUnverified: true,
		GeneratedAt:       generatedAt,
	})
}

// TaskReportHTML renders a proof-first HTML report snapshot for live, paused,
// stopped, or final assessments. Zero external network resources.
func TaskReportHTML(fs []*db.DBFinding, meta TaskReportMeta) string {
	verified, weak := splitFindingsByProof(fs)
	counts := ComputeTaskReportCounts(fs)
	scorecard := BuildHardeningScorecard(fs)

	var b strings.Builder
	b.WriteString(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">`)
	b.WriteString(`<title>ARTEX Security Assessment Report</title>`)
	b.WriteString(`<style>
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:1040px;margin:0 auto;padding:32px 24px;color:#0f172a;line-height:1.55;background:#fff}
header{border-bottom:2px solid #0f172a;padding-bottom:16px;margin-bottom:20px}
h1{margin:6px 0 6px;font-size:26px}
.banner{display:inline-block;padding:4px 10px;border-radius:6px;font-size:11px;font-weight:700;letter-spacing:.04em;background:#0f172a;color:#fff}
.banner-stopped,.banner-paused{background:#b45309}
.banner-live{background:#1d4ed8}
.banner-final{background:#047857}
.meta{color:#475569;font-size:13px}
.grid{display:grid;grid-template-columns:repeat(6,1fr);gap:10px;margin:18px 0 24px}
.kpi{border:1px solid #e2e8f0;border-radius:8px;padding:10px 12px}
.kpi .n{font-size:22px;font-weight:700}
table{width:100%;border-collapse:collapse;margin:12px 0 24px;font-size:13px}
th,td{border:1px solid #e2e8f0;padding:8px 10px;text-align:left;vertical-align:top}
th{background:#f8fafc;font-weight:600}
.card{border:1px solid #e2e8f0;border-radius:8px;padding:16px 18px;margin-bottom:16px;page-break-inside:avoid}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;text-transform:uppercase;color:#fff;background:#64748b;margin-right:6px}
.sev-critical{background:#be123c}.sev-high{background:#dc2626}.sev-medium{background:#d97706}.sev-low{background:#475569}
.proof-strong{background:#047857}.proof-moderate{background:#0369a1}.proof-weak{background:#b45309}
.st-pass{color:#047857;font-weight:600}.st-needs_hardening{color:#b45309;font-weight:600}.st-critical_gap{color:#be123c;font-weight:600}
.two-col{display:grid;grid-template-columns:1fr 1fr;gap:12px}
.hash{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;color:#475569;word-break:break-all}
pre{background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px;padding:10px 12px;overflow-x:auto;font-size:12px;white-space:pre-wrap;word-break:break-word;margin:6px 0 12px}
@media print{body{padding:0}.card{border-color:#cbd5e1}}
@media(max-width:760px){.grid{grid-template-columns:repeat(3,1fr)}.two-col{grid-template-columns:1fr}}
</style></head><body>`)

	kind := strings.ToLower(nz(meta.Kind, "live"))
	b.WriteString(`<header>`)
	fmt.Fprintf(&b, `<span class="banner banner-%s">%s</span>`, html.EscapeString(kind), html.EscapeString(kindBannerText(kind)))
	fmt.Fprintf(&b, `<h1>%s</h1>`, html.EscapeString(nz(meta.TaskTitle, "ARTEX Security Assessment Report")))
	fmt.Fprintf(&b, `<div class="meta"><strong>Platform:</strong> ARTEX (Developer: Willy Gailo) &middot; <strong>Generated:</strong> %s`,
		html.EscapeString(meta.GeneratedAt.Format("2006-01-02 15:04:05")))
	if meta.RoEClient != "" || meta.RoERef != "" {
		fmt.Fprintf(&b, ` &middot; <strong>RoE:</strong> %s (%s / %s)`,
			html.EscapeString(nz(meta.RoEClient, "—")),
			html.EscapeString(nz(meta.RoERef, "—")),
			html.EscapeString(nz(meta.RoEProfile, "standard")))
	} else {
		b.WriteString(` &middot; <strong>Authorization:</strong> Authorized scoped assessment`)
	}
	b.WriteString(`</div>`)
	if strings.TrimSpace(meta.Goal) != "" {
		fmt.Fprintf(&b, `<div class="meta" style="margin-top:4px"><strong>Goal:</strong> %s</div>`, html.EscapeString(meta.Goal))
	}
	b.WriteString(`</header>`)

	b.WriteString(`<div class="grid">`)
	fmt.Fprintf(&b, `<div class="kpi"><div class="meta">Critical</div><div class="n">%d</div></div>`, counts.Critical)
	fmt.Fprintf(&b, `<div class="kpi"><div class="meta">High</div><div class="n">%d</div></div>`, counts.High)
	fmt.Fprintf(&b, `<div class="kpi"><div class="meta">Medium</div><div class="n">%d</div></div>`, counts.Medium)
	fmt.Fprintf(&b, `<div class="kpi"><div class="meta">Low</div><div class="n">%d</div></div>`, counts.Low)
	fmt.Fprintf(&b, `<div class="kpi"><div class="meta">Strong / Mod Proof</div><div class="n">%d / %d</div></div>`, counts.StrongProof, counts.ModerateProof)
	fmt.Fprintf(&b, `<div class="kpi"><div class="meta">Hardening Score</div><div class="n">%d/100</div></div>`, scorecard.Score)
	b.WriteString(`</div>`)

	b.WriteString(`<h2>Hardening Baseline Scorecard</h2><table><thead><tr><th>Security Domain</th><th>Status</th><th>Findings</th><th>Highest</th><th>Recommended Hardening</th></tr></thead><tbody>`)
	for _, d := range scorecard.Domains {
		fmt.Fprintf(&b, `<tr><td><strong>%s</strong></td><td class="st-%s">%s</td><td>%d</td><td>%s</td><td>%s</td></tr>`,
			html.EscapeString(d.Domain), html.EscapeString(d.Status), html.EscapeString(d.StatusLabel),
			d.FindingsCount, html.EscapeString(nz(strings.ToUpper(d.HighestSev), "—")), html.EscapeString(d.Recommendation))
	}
	b.WriteString(`</tbody></table>`)

	if len(meta.ExposurePaths) > 0 {
		b.WriteString(`<h2>Theoretical Exposure Paths (Ranked by Likelihood &times; Impact)</h2><p class="meta">Read-only graph modeling over observed layers and findings (zero live lateral movement or exploit chaining).</p>`)
		b.WriteString(`<table><thead><tr><th>Asset Group</th><th>Layers</th><th>L</th><th>I</th><th>Risk (L&times;I)</th><th>KEV</th><th>Choke Point</th><th>Remediation</th></tr></thead><tbody>`)
		for _, p := range meta.ExposurePaths {
			kev := "No"
			if p.HasKEV {
				kev = "YES"
			}
			fmt.Fprintf(&b, `<tr><td>%s</td><td>%s</td><td>%.1f</td><td>%.1f</td><td><strong>%d</strong></td><td>%s</td><td>%s</td><td>%s</td></tr>`,
				html.EscapeString(guard.RedactSecrets(p.GroupKey)),
				html.EscapeString(strings.Join(p.Layers, " → ")),
				p.LikelihoodScore, p.ImpactScore, p.RiskScore, kev,
				html.EscapeString(p.ChokePoint),
				html.EscapeString(guard.RedactSecrets(p.Remediation)))
		}
		b.WriteString(`</tbody></table>`)
	}
	if len(meta.TopFixes) > 0 {
		b.WriteString(`<h3>Top Choke-Point Remediation Actions</h3><table><thead><tr><th>Layer</th><th>Priority</th><th>Paths</th><th>Risk Reduced</th><th>Action</th></tr></thead><tbody>`)
		for _, fx := range meta.TopFixes {
			fmt.Fprintf(&b, `<tr><td><strong>%s</strong></td><td>%s</td><td>%d</td><td>%d</td><td>%s</td></tr>`,
				html.EscapeString(fx.Layer),
				html.EscapeString(strings.ToUpper(fx.Priority)),
				fx.PathsImpact, fx.RiskReduced,
				html.EscapeString(guard.RedactSecrets(fx.Action)))
		}
		b.WriteString(`</tbody></table>`)
	}
	if len(meta.Assumptions) > 0 || len(meta.Fallbacks) > 0 {
		b.WriteString(`<h2>Assessment Assumptions &amp; Fallback Log</h2>`)
		if len(meta.Assumptions) > 0 {
			b.WriteString(`<h3>Explicit Assumptions</h3><ul>`)
			for _, a := range meta.Assumptions {
				fmt.Fprintf(&b, `<li>%s</li>`, html.EscapeString(guard.RedactSecrets(strings.TrimSpace(a))))
			}
			b.WriteString(`</ul>`)
		}
		if len(meta.Fallbacks) > 0 {
			b.WriteString(`<h3>Non-Destructive Fallbacks Declared / Taken</h3><ul>`)
			for _, fb := range meta.Fallbacks {
				fmt.Fprintf(&b, `<li>%s</li>`, html.EscapeString(guard.RedactSecrets(strings.TrimSpace(fb))))
			}
			b.WriteString(`</ul>`)
		}
	}

	b.WriteString(`<h2>Verified Findings (Proof-Backed)</h2>`)
	if len(verified) == 0 {
		b.WriteString(`<p><em>No proof-backed confirmed findings in this snapshot.</em></p>`)
	}
	for i, f := range verified {
		writeFindingHTMLCard(&b, i+1, f)
	}

	if meta.IncludeUnverified && len(weak) > 0 {
		b.WriteString(`<h2>Appendix: Unverified / Weak-Proof Leads</h2>`)
		b.WriteString(`<p class="meta">These entries do not yet meet the reproducible proof bar and are excluded from confirmed executive counts.</p>`)
		for i, f := range weak {
			writeFindingHTMLCard(&b, i+1, f)
		}
	}
	b.WriteString(`</body></html>`)
	return b.String()
}

func writeFindingHTMLCard(b *strings.Builder, idx int, f *db.DBFinding) {
	sev := strings.ToLower(nz(f.Severity, "info"))
	grade := effectiveProofGrade(f)
	hash := effectiveProofHash(f)
	title := guard.RedactSecrets(findingTitle(f))

	fmt.Fprintf(b, `<section class="card"><h3><span class="badge sev-%s">%s</span><span class="badge proof-%s">proof: %s</span>%d. %s</h3>`,
		html.EscapeString(sev), html.EscapeString(sev), html.EscapeString(grade), html.EscapeString(grade), idx, html.EscapeString(title))
	fmt.Fprintf(b, `<div class="meta"><strong>Status:</strong> %s &middot; <strong>Verification:</strong> %s`,
		html.EscapeString(nz(f.Status, "pending")),
		html.EscapeString(nz(f.VerificationState, "unverified")))
	if f.SeenCount > 1 {
		fmt.Fprintf(b, ` &middot; <strong>Seen:</strong> %dx`, f.SeenCount)
	}
	if f.CVSSScore > 0 {
		fmt.Fprintf(b, ` &middot; <strong>CVSS:</strong> %.1f`, f.CVSSScore)
	}
	if f.CWEID != "" {
		fmt.Fprintf(b, ` &middot; <strong>CWE:</strong> %s`, html.EscapeString(f.CWEID))
	}
	if f.OWASPCategory != "" {
		fmt.Fprintf(b, ` &middot; <strong>OWASP:</strong> %s`, html.EscapeString(f.OWASPCategory))
	}
	if f.AttackTechnique != "" {
		fmt.Fprintf(b, ` &middot; <strong>ATT&amp;CK/WSTG:</strong> %s`, html.EscapeString(f.AttackTechnique))
	}
	if f.SLADueAt != nil {
		fmt.Fprintf(b, ` &middot; <strong>SLA Due:</strong> %s`, html.EscapeString(f.SLADueAt.Format("2006-01-02")))
	}
	fmt.Fprintf(b, ` &middot; <strong>Discovered:</strong> %s</div>`, html.EscapeString(f.CreatedAt.Format("2006-01-02 15:04:05")))
	if hash != "" {
		fmt.Fprintf(b, `<div class="hash"><strong>SHA-256 Proof Hash:</strong> %s</div>`, html.EscapeString(hash))
	}
	if s := strings.TrimSpace(f.Summary); s != "" {
		fmt.Fprintf(b, `<p>%s</p>`, html.EscapeString(guard.RedactSecrets(s)))
	}
	if st := strings.TrimSpace(f.PoCSteps); st != "" {
		fmt.Fprintf(b, `<strong>PoC Reproduction Steps</strong><pre>%s</pre>`, html.EscapeString(guard.RedactSecrets(st)))
	}
	if cmd := strings.TrimSpace(f.PoCCommand); cmd != "" {
		fmt.Fprintf(b, `<strong>Reproduce Command (Sanitized)</strong><pre>%s</pre>`, html.EscapeString(guard.RedactSecrets(cmd)))
	}
	if strings.TrimSpace(f.PoCBaseline) != "" || strings.TrimSpace(f.PoCObserved) != "" {
		b.WriteString(`<div class="two-col"><div><strong>Baseline / Control</strong>`)
		fmt.Fprintf(b, `<pre>%s</pre></div><div><strong>Observed Proof Output</strong><pre>%s</pre></div></div>`,
			html.EscapeString(guard.RedactSecrets(nz(f.PoCBaseline, "—"))),
			html.EscapeString(guard.RedactSecrets(nz(f.PoCObserved, "—"))))
	}
	if e := strings.TrimSpace(f.Evidence); e != "" {
		fmt.Fprintf(b, `<strong>Evidence Log</strong><pre>%s</pre>`, html.EscapeString(guard.RedactSecrets(e)))
	}
	if len(f.TrafficBindings) > 0 {
		b.WriteString(`<strong>Linked HTTP Traffic Proof</strong><table><thead><tr><th>Role</th><th>Request</th><th>Status</th><th>SHA-256 (Req / Resp)</th></tr></thead><tbody>`)
		for _, tb := range f.TrafficBindings {
			fmt.Fprintf(b, `<tr><td>%s</td><td><code>%s %s</code></td><td>%d</td><td class="hash">%s / %s</td></tr>`,
				html.EscapeString(tb.Role),
				html.EscapeString(tb.Snapshot.Method),
				html.EscapeString(tb.Snapshot.URL),
				tb.Snapshot.Status,
				html.EscapeString(nz(tb.Snapshot.ReqHash, "—")),
				html.EscapeString(nz(tb.Snapshot.RespHash, "—")))
		}
		b.WriteString(`</tbody></table>`)
	}
	if rem := strings.TrimSpace(f.Remediation); rem != "" {
		fmt.Fprintf(b, `<strong>Remediation</strong><pre>%s</pre>`, html.EscapeString(guard.RedactSecrets(rem)))
	}
	if hs := strings.TrimSpace(f.HardeningSnippet); hs != "" {
		fmt.Fprintf(b, `<strong>Hardening Snippet</strong><pre>%s</pre>`, html.EscapeString(guard.RedactSecrets(hs)))
	}
	if rt := strings.TrimSpace(f.PoCRetestCmd); rt != "" {
		fmt.Fprintf(b, `<strong>Retest Verification Command</strong><pre>%s</pre>`, html.EscapeString(guard.RedactSecrets(rt)))
	}
	if det := strings.TrimSpace(f.DetectionRule); det != "" {
		fmt.Fprintf(b, `<strong>Purple-Team Detection Guidance</strong><pre>%s</pre>`, html.EscapeString(guard.RedactSecrets(det)))
	}
	if rep := strings.TrimSpace(f.Report); rep != "" {
		fmt.Fprintf(b, `<strong>Detailed Analysis</strong><pre>%s</pre>`, html.EscapeString(guard.RedactSecrets(rep)))
	}
	b.WriteString(`</section>`)
}
