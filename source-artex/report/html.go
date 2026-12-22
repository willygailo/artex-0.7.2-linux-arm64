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
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	counts := map[string]int{}
	for _, f := range items {
		counts[strings.ToLower(f.Severity)]++
	}

	var b strings.Builder
	b.WriteString(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">`)
	b.WriteString(`<title>ARTEX Security Assessment Report</title>`)
	b.WriteString(`<style>
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:980px;margin:0 auto;padding:32px 24px;color:#0f172a;line-height:1.55;background:#fff}
header{border-bottom:2px solid #0f172a;padding-bottom:16px;margin-bottom:24px}
h1{margin:0 0 6px;font-size:26px}
.meta{color:#475569;font-size:13px}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:20px 0 28px}
.kpi{border:1px solid #e2e8f0;border-radius:8px;padding:12px 14px}
.kpi .n{font-size:24px;font-weight:700}
.card{border:1px solid #e2e8f0;border-radius:8px;padding:16px 18px;margin-bottom:16px;page-break-inside:avoid}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;text-transform:uppercase;color:#fff;background:#64748b;margin-right:8px}
.sev-critical{background:#be123c}.sev-high{background:#dc2626}.sev-medium{background:#d97706}.sev-low{background:#475569}
pre{background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px;padding:12px;overflow-x:auto;font-size:12px;white-space:pre-wrap;word-break:break-word}
@media print{body{padding:0}.card{border-color:#cbd5e1}}
</style></head><body>`)
	b.WriteString(`<header><h1>ARTEX Security Assessment Report</h1>`)
	fmt.Fprintf(&b, `<div class="meta"><strong>Platform:</strong> ARTEX (Developer: Willy Gailo) &middot; <strong>Authorization:</strong> Authorized scoped assessment &middot; <strong>Generated:</strong> %s &middot; <strong>Total Findings:</strong> %d</div></header>`,
		html.EscapeString(generatedAt.Format("2006-01-02 15:04:05")), len(items))

	b.WriteString(`<div class="grid">`)
	for _, s := range []struct{ key, label string }{
		{"critical", "Critical"}, {"high", "High"}, {"medium", "Medium"}, {"low", "Low"},
	} {
		fmt.Fprintf(&b, `<div class="kpi"><div class="meta">%s</div><div class="n">%d</div></div>`, s.label, counts[s.key])
	}
	b.WriteString(`</div>`)

	if len(items) == 0 {
		b.WriteString(`<p><em>No matching findings.</em></p>`)
	}
	for i, f := range items {
		sev := strings.ToLower(nz(f.Severity, "info"))
		title := guard.RedactSecrets(findingTitle(f))
		fmt.Fprintf(&b, `<section class="card"><h2><span class="badge sev-%s">%s</span>%d. %s</h2>`,
			html.EscapeString(sev), html.EscapeString(sev), i+1, html.EscapeString(title))
		fmt.Fprintf(&b, `<div class="meta"><strong>Status:</strong> %s &middot; <strong>Verification:</strong> %s`,
			html.EscapeString(nz(f.Status, "pending")),
			html.EscapeString(nz(f.VerificationState, "unverified")))
		if f.SeenCount > 1 {
			fmt.Fprintf(&b, ` &middot; <strong>Seen:</strong> %dx`, f.SeenCount)
		}
		if f.CVSSScore > 0 {
			fmt.Fprintf(&b, ` &middot; <strong>CVSS:</strong> %.1f`, f.CVSSScore)
		}
		if f.CWEID != "" {
			fmt.Fprintf(&b, ` &middot; <strong>CWE:</strong> %s`, html.EscapeString(f.CWEID))
		}
		if f.OWASPCategory != "" {
			fmt.Fprintf(&b, ` &middot; <strong>OWASP:</strong> %s`, html.EscapeString(f.OWASPCategory))
		}
		if f.AttackTechnique != "" {
			fmt.Fprintf(&b, ` &middot; <strong>ATT&amp;CK/WSTG:</strong> %s`, html.EscapeString(f.AttackTechnique))
		}
		if f.SLADueAt != nil {
			fmt.Fprintf(&b, ` &middot; <strong>SLA Due:</strong> %s`, html.EscapeString(f.SLADueAt.Format("2006-01-02")))
		}
		if f.VulnClass != "" {
			fmt.Fprintf(&b, ` &middot; <strong>Category:</strong> %s`, html.EscapeString(f.VulnClass))
		}
		if f.TaskDescription != "" {
			fmt.Fprintf(&b, ` &middot; <strong>Task:</strong> %s`, html.EscapeString(f.TaskDescription))
		}
		fmt.Fprintf(&b, ` &middot; <strong>Discovered:</strong> %s</div>`, html.EscapeString(f.CreatedAt.Format("2006-01-02 15:04:05")))
		if s := strings.TrimSpace(f.Summary); s != "" {
			fmt.Fprintf(&b, `<p>%s</p>`, html.EscapeString(guard.RedactSecrets(s)))
		}
		if e := strings.TrimSpace(f.Evidence); e != "" {
			fmt.Fprintf(&b, `<strong>Evidence</strong><pre>%s</pre>`, html.EscapeString(guard.RedactSecrets(e)))
		}
		if rem := strings.TrimSpace(f.Remediation); rem != "" {
			fmt.Fprintf(&b, `<strong>Remediation</strong><pre>%s</pre>`, html.EscapeString(guard.RedactSecrets(rem)))
		}
		if det := strings.TrimSpace(f.DetectionRule); det != "" {
			fmt.Fprintf(&b, `<strong>Purple-Team Detection Guidance</strong><pre>%s</pre>`, html.EscapeString(guard.RedactSecrets(det)))
		}
		if rep := strings.TrimSpace(f.Report); rep != "" {
			fmt.Fprintf(&b, `<strong>Detailed Report</strong><pre>%s</pre>`, html.EscapeString(guard.RedactSecrets(rep)))
		}
		b.WriteString(`</section>`)
	}
	b.WriteString(`</body></html>`)
	return b.String()
}
