package report

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

// 发现页「导出」用的渲染:把一批 findings 表行渲染成汇总 Markdown、单条 Markdown、
// 或 CSV。JSON 由 server 层直接用 DTO 序列化,不在此处。

// sortFindingsForExport 按严重等级降序、再按时间倒序排,与汇总报告的分组一致。
func sortFindingsForExport(fs []*db.DBFinding) {
	sort.SliceStable(fs, func(i, j int) bool {
		ri, rj := sevRank[fs[i].Severity], sevRank[fs[j].Severity]
		if ri != rj {
			return ri < rj // sevRank 越小越严重
		}
		return fs[i].CreatedAt.After(fs[j].CreatedAt)
	})
}

// findingTitle 取漏洞可读标题:名称 → 类别 → 「未分类」。
func findingTitle(f *db.DBFinding) string {
	return nz(f.Name, nz(f.VulnClass, "Uncategorized"))
}

// FindingsMarkdown 把一批 findings 整合成一份汇总报告(摘要 + 按严重等级分组,
// 每条含类别/状态/所属任务/证据/详细报告)。
func FindingsMarkdown(fs []*db.DBFinding, generatedAt time.Time) string {
	return TaskReportMarkdown(fs, TaskReportMeta{
		Kind:              "final",
		IncludeUnverified: true,
		GeneratedAt:       generatedAt,
	})
}

// TaskReportMarkdown renders a proof-first Markdown report (supporting live,
// paused, stopped, and final snapshots) with hardening scorecard and appendix.
func TaskReportMarkdown(fs []*db.DBFinding, meta TaskReportMeta) string {
	verified, weak := splitFindingsByProof(fs)
	counts := ComputeTaskReportCounts(fs)
	scorecard := BuildHardeningScorecard(fs)

	var b strings.Builder
	title := nz(meta.TaskTitle, "Findings Summary Report")
	fmt.Fprintf(&b, "# %s\n\n", title)
	fmt.Fprintf(&b, "> **%s**\n\n", kindBannerText(meta.Kind))
	b.WriteString("- **Platform**: ARTEX (Developer: Willy Gailo)\n")
	if meta.RoEClient != "" || meta.RoERef != "" {
		fmt.Fprintf(&b, "- **Authorization / RoE**: Client=%s | Ref=%s | Profile=%s\n", nz(meta.RoEClient, "—"), nz(meta.RoERef, "—"), nz(meta.RoEProfile, "standard"))
	} else {
		b.WriteString("- **Authorization**: Authorized scoped assessment\n")
	}
	if meta.Goal != "" {
		fmt.Fprintf(&b, "- **Goal**: %s\n", meta.Goal)
	}
	fmt.Fprintf(&b, "- **Generated at**: %s\n", meta.GeneratedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- **Hardening Score**: %d/100\n", scorecard.Score)
	fmt.Fprintf(&b, "- **Confirmed Findings (Proof-Backed)**: %d (Strong: %d | Moderate: %d)\n", counts.Total, counts.StrongProof, counts.ModerateProof)
	fmt.Fprintf(&b, "- **Unverified / Weak-Proof Leads**: %d\n\n", counts.UnverifiedLeads)

	b.WriteString("## Executive Summary\n\n")
	b.WriteString("| Severity | Proof-Backed Count |\n| --- | :---: |\n")
	fmt.Fprintf(&b, "| Critical | %d |\n", counts.Critical)
	fmt.Fprintf(&b, "| High | %d |\n", counts.High)
	fmt.Fprintf(&b, "| Medium | %d |\n", counts.Medium)
	fmt.Fprintf(&b, "| Low | %d |\n\n", counts.Low)

	b.WriteString(HardeningChecklistMarkdown(scorecard))
	writeExposurePathsMarkdown(&b, meta)
	writeAssumptionsAndFallbacksMarkdown(&b, meta)

	if len(verified) == 0 {
		b.WriteString("## Verified Findings\n\n_No proof-backed confirmed findings in this snapshot._\n\n")
	} else {
		b.WriteString("## Verified Findings (With PoC & Hardening)\n\n")
		for i, f := range verified {
			writeFindingMarkdownSection(&b, i+1, f)
		}
	}

	if meta.IncludeUnverified && len(weak) > 0 {
		b.WriteString("## Appendix: Unverified / Weak-Proof Leads\n\n")
		b.WriteString("_The items below lack complete reproducible proof and are excluded from confirmed executive totals until verified._\n\n")
		for i, f := range weak {
			writeFindingMarkdownSection(&b, i+1, f)
		}
	}
	return b.String()
}

func writeExposurePathsMarkdown(b *strings.Builder, meta TaskReportMeta) {
	if len(meta.ExposurePaths) == 0 && len(meta.TopFixes) == 0 {
		return
	}
	b.WriteString("## Theoretical Exposure Paths (Ranked by Likelihood × Impact)\n\n")
	b.WriteString("_Read-only graph modeling over observed layers and findings (zero live lateral movement or exploit chaining)._\n\n")
	if len(meta.ExposurePaths) > 0 {
		b.WriteString("| Asset Group | Layers | Likelihood (0-10) | Impact (0-10) | Risk (L×I) | KEV | Choke Point | Remediation |\n")
		b.WriteString("| --- | --- | :---: | :---: | :---: | :---: | --- | --- |\n")
		for _, p := range meta.ExposurePaths {
			kev := "No"
			if p.HasKEV {
				kev = "YES"
			}
			fmt.Fprintf(b, "| %s | %s | %.1f | %.1f | **%d** | %s | %s | %s |\n",
				mdPipeSafe(guard.RedactSecrets(p.GroupKey)),
				mdPipeSafe(strings.Join(p.Layers, " → ")),
				p.LikelihoodScore,
				p.ImpactScore,
				p.RiskScore,
				kev,
				mdPipeSafe(p.ChokePoint),
				mdPipeSafe(guard.RedactSecrets(p.Remediation)),
			)
		}
		b.WriteString("\n")
	}
	if len(meta.TopFixes) > 0 {
		b.WriteString("### Top Choke-Point Remediation Actions\n\n")
		b.WriteString("| Layer | Priority | Paths Impacted | Total Risk Reduced | Action |\n")
		b.WriteString("| --- | :---: | :---: | :---: | --- |\n")
		for _, fx := range meta.TopFixes {
			fmt.Fprintf(b, "| %s | %s | %d | %d | %s |\n",
				mdPipeSafe(fx.Layer),
				strings.ToUpper(fx.Priority),
				fx.PathsImpact,
				fx.RiskReduced,
				mdPipeSafe(guard.RedactSecrets(fx.Action)),
			)
		}
		b.WriteString("\n")
	}
}

func writeAssumptionsAndFallbacksMarkdown(b *strings.Builder, meta TaskReportMeta) {
	if len(meta.Assumptions) == 0 && len(meta.Fallbacks) == 0 {
		return
	}
	b.WriteString("## Assessment Assumptions & Fallback Log\n\n")
	if len(meta.Assumptions) > 0 {
		b.WriteString("### Explicit Assumptions\n\n")
		for _, a := range meta.Assumptions {
			fmt.Fprintf(b, "- %s\n", guard.RedactSecrets(strings.TrimSpace(a)))
		}
		b.WriteString("\n")
	}
	if len(meta.Fallbacks) > 0 {
		b.WriteString("### Non-Destructive Fallbacks Declared / Taken\n\n")
		for _, fb := range meta.Fallbacks {
			fmt.Fprintf(b, "- %s\n", guard.RedactSecrets(strings.TrimSpace(fb)))
		}
		b.WriteString("\n")
	}
}

func mdPipeSafe(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\n", " "), "|", "\\|")
}

func writeFindingMarkdownSection(b *strings.Builder, idx int, f *db.DBFinding) {
	grade := strings.ToUpper(effectiveProofGrade(f))
	hash := effectiveProofHash(f)
	fmt.Fprintf(b, "### %d. [%s] %s\n\n", idx, strings.ToUpper(nz(f.Severity, "info")), guard.RedactSecrets(findingTitle(f)))
	if f.VulnClass != "" {
		fmt.Fprintf(b, "- **Category**: %s\n", f.VulnClass)
	}
	fmt.Fprintf(b, "- **Proof Grade**: %s\n", grade)
	if hash != "" {
		fmt.Fprintf(b, "- **Proof Integrity (SHA-256)**: `%s`\n", hash)
	}
	fmt.Fprintf(b, "- **Status**: %s | **Verification**: %s\n", nz(f.Status, "pending"), nz(f.VerificationState, "unverified"))
	if f.SeenCount > 1 {
		fmt.Fprintf(b, "- **Occurrences (deduplicated)**: %d\n", f.SeenCount)
	}
	if f.CVSSScore > 0 {
		fmt.Fprintf(b, "- **CVSS v3.1**: %.1f %s\n", f.CVSSScore, f.CVSSVector)
	}
	if f.CVSSV4Score > 0 || f.CVSSV4Vector != "" {
		fmt.Fprintf(b, "- **CVSS v4.0**: %.1f %s\n", f.CVSSV4Score, f.CVSSV4Vector)
	}
	if len(f.CVEIDs) > 0 {
		fmt.Fprintf(b, "- **CVEs**: %s\n", strings.Join(f.CVEIDs, ", "))
	}
	if f.EPSSScore > 0 {
		fmt.Fprintf(b, "- **EPSS**: %.2f%% (percentile: %.1f%%)\n", f.EPSSScore*100, f.EPSSPercentile*100)
	}
	if f.IsKEV {
		fmt.Fprintf(b, "- **CISA KEV**: YES (Ransomware: %s)\n", nz(f.KEVRansomware, "Unknown"))
	}
	if f.AutumnRiskScore > 0 {
		fmt.Fprintf(b, "- **Autumn Risk Score**: %.1f/100 (%s)\n", f.AutumnRiskScore, nz(f.AutumnPriorityTier, "—"))
	}
	if f.FixedVersion != "" {
		fmt.Fprintf(b, "- **Fixed Version**: %s\n", f.FixedVersion)
	}
	if f.Ecosystem != "" {
		fmt.Fprintf(b, "- **Ecosystem**: %s\n", f.Ecosystem)
	}
	if f.CompensatingControls != "" {
		fmt.Fprintf(b, "- **Compensating Controls**: %s\n", guard.RedactSecrets(f.CompensatingControls))
	}
	if f.FalsePositiveReason != "" {
		fmt.Fprintf(b, "- **False-Positive Analysis**: %s\n", guard.RedactSecrets(f.FalsePositiveReason))
	}
	if f.CWEID != "" {
		fmt.Fprintf(b, "- **CWE**: %s\n", f.CWEID)
	}
	if f.OWASPCategory != "" {
		fmt.Fprintf(b, "- **OWASP**: %s\n", f.OWASPCategory)
	}
	if f.AttackTechnique != "" {
		fmt.Fprintf(b, "- **ATT&CK / WSTG**: %s\n", f.AttackTechnique)
	}
	if f.SLADueAt != nil {
		fmt.Fprintf(b, "- **SLA Due**: %s\n", f.SLADueAt.Format("2006-01-02"))
	}
	if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
		fmt.Fprintf(b, "- **Task**: %s\n", desc)
	}
	fmt.Fprintf(b, "- **Discovered at**: %s\n\n", f.CreatedAt.Format("2006-01-02 15:04:05"))
	if s := strings.TrimSpace(f.Summary); s != "" {
		fmt.Fprintf(b, "%s\n\n", guard.RedactSecrets(s))
	}
	if st := strings.TrimSpace(f.PoCSteps); st != "" {
		fmt.Fprintf(b, "**PoC Steps:**\n\n%s\n\n", guard.RedactSecrets(st))
	}
	if cmd := strings.TrimSpace(f.PoCCommand); cmd != "" {
		fmt.Fprintf(b, "**Reproduce Command:**\n\n```sh\n%s\n```\n\n", guard.RedactSecrets(cmd))
	}
	if base := strings.TrimSpace(f.PoCBaseline); base != "" {
		fmt.Fprintf(b, "**Baseline / Control:**\n\n```\n%s\n```\n\n", guard.RedactSecrets(base))
	}
	if obs := strings.TrimSpace(f.PoCObserved); obs != "" {
		fmt.Fprintf(b, "**Observed Proof Output:**\n\n```\n%s\n```\n\n", guard.RedactSecrets(obs))
	}
	if e := strings.TrimSpace(f.Evidence); e != "" {
		fmt.Fprintf(b, "**Evidence:**\n\n```\n%s\n```\n\n", guard.RedactSecrets(e))
	}
	if rem := strings.TrimSpace(f.Remediation); rem != "" {
		fmt.Fprintf(b, "**Remediation:**\n\n%s\n\n", guard.RedactSecrets(rem))
	}
	if hs := strings.TrimSpace(f.HardeningSnippet); hs != "" {
		fmt.Fprintf(b, "**Hardening Snippet:**\n\n```\n%s\n```\n\n", guard.RedactSecrets(hs))
	}
	if rt := strings.TrimSpace(f.PoCRetestCmd); rt != "" {
		fmt.Fprintf(b, "**Retest Verification Command:**\n\n```sh\n%s\n```\n\n", guard.RedactSecrets(rt))
	}
	if det := strings.TrimSpace(f.DetectionRule); det != "" {
		fmt.Fprintf(b, "**Purple-Team Detection Guidance:**\n\n```\n%s\n```\n\n", guard.RedactSecrets(det))
	}
	if rep := strings.TrimSpace(f.Report); rep != "" {
		b.WriteString("**Detailed Report:**\n\n")
		b.WriteString(guard.RedactSecrets(rep))
		b.WriteString("\n\n")
	}
	b.WriteString(findingTrafficMarkdown(f, false))
	b.WriteString("---\n\n")
}

// SingleFindingMarkdown 渲染单条漏洞为一份独立 Markdown(用于「一漏洞一文件」打包)。
func SingleFindingMarkdown(f *db.DBFinding, generatedAt time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# [%s] %s\n\n", strings.ToUpper(nz(f.Severity, "info")), guard.RedactSecrets(findingTitle(f)))
	if f.VulnClass != "" {
		fmt.Fprintf(&b, "- **Category**: %s\n", f.VulnClass)
	}
	fmt.Fprintf(&b, "- **Proof Grade**: %s\n", strings.ToUpper(effectiveProofGrade(f)))
	if hash := effectiveProofHash(f); hash != "" {
		fmt.Fprintf(&b, "- **Proof Integrity (SHA-256)**: `%s`\n", hash)
	}
	fmt.Fprintf(&b, "- **Severity**: %s\n", nz(f.Severity, "info"))
	fmt.Fprintf(&b, "- **Status**: %s\n", nz(f.Status, "pending"))
	if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
		fmt.Fprintf(&b, "- **Task**: %s\n", desc)
	}
	fmt.Fprintf(&b, "- **Discovered at**: %s\n", f.CreatedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- **Generated at**: %s\n\n", generatedAt.Format("2006-01-02 15:04:05"))
	if s := strings.TrimSpace(f.Summary); s != "" {
		fmt.Fprintf(&b, "## Overview\n\n%s\n\n", guard.RedactSecrets(s))
	}
	if st := strings.TrimSpace(f.PoCSteps); st != "" {
		fmt.Fprintf(&b, "## PoC Steps\n\n%s\n\n", guard.RedactSecrets(st))
	}
	if cmd := strings.TrimSpace(f.PoCCommand); cmd != "" {
		fmt.Fprintf(&b, "## Reproduce Command\n\n```sh\n%s\n```\n\n", guard.RedactSecrets(cmd))
	}
	if base := strings.TrimSpace(f.PoCBaseline); base != "" {
		fmt.Fprintf(&b, "## Baseline / Control\n\n```\n%s\n```\n\n", guard.RedactSecrets(base))
	}
	if obs := strings.TrimSpace(f.PoCObserved); obs != "" {
		fmt.Fprintf(&b, "## Observed Proof Output\n\n```\n%s\n```\n\n", guard.RedactSecrets(obs))
	}
	if e := strings.TrimSpace(f.Evidence); e != "" {
		fmt.Fprintf(&b, "## Evidence\n\n```\n%s\n```\n\n", guard.RedactSecrets(e))
	}
	if rem := strings.TrimSpace(f.Remediation); rem != "" {
		fmt.Fprintf(&b, "## Remediation\n\n%s\n\n", guard.RedactSecrets(rem))
	}
	if hs := strings.TrimSpace(f.HardeningSnippet); hs != "" {
		fmt.Fprintf(&b, "## Hardening Snippet\n\n```\n%s\n```\n\n", guard.RedactSecrets(hs))
	}
	if rt := strings.TrimSpace(f.PoCRetestCmd); rt != "" {
		fmt.Fprintf(&b, "## Retest Verification Command\n\n```sh\n%s\n```\n\n", guard.RedactSecrets(rt))
	}
	if det := strings.TrimSpace(f.DetectionRule); det != "" {
		fmt.Fprintf(&b, "## Purple-Team Detection Guidance\n\n```\n%s\n```\n\n", guard.RedactSecrets(det))
	}
	if rep := strings.TrimSpace(f.Report); rep != "" {
		b.WriteString("## Detailed Report\n\n")
		b.WriteString(guard.RedactSecrets(rep))
		b.WriteString("\n")
	}
	b.WriteString(findingTrafficMarkdown(f, true))
	return b.String()
}

var unsafeFilenameChars = regexp.MustCompile(`[^\p{Han}\p{L}\p{N}._-]+`)

// FindingFilename 为「一漏洞一文件」生成安全的 .md 文件名,形如
// `critical_SQL注入_#123.md`。去掉路径分隔符与控制字符,避免 zip 内非法路径。
func FindingFilename(f *db.DBFinding) string {
	sev := nz(f.Severity, "info")
	title := findingTitle(f)
	name := fmt.Sprintf("%s_%s_#%d", sev, title, f.ID)
	name = unsafeFilenameChars.ReplaceAllString(name, "_")
	name = strings.Trim(name, "._")
	if name == "" {
		name = fmt.Sprintf("finding_%d", f.ID)
	}
	// 防御性:再剥一层路径,杜绝 zip slip。
	name = path.Base(name)
	if len(name) > 120 {
		name = name[:120]
	}
	return name + ".md"
}

// csvSafeCell neutralizes spreadsheet formula injection (CWE-1236) and redacts secrets.
func csvSafeCell(s string) string {
	out := guard.RedactSecrets(s)
	trimmed := strings.TrimLeft(out, " ")
	if trimmed != "" {
		switch trimmed[0] {
		case '=', '+', '-', '@', '\t', '\r':
			return "'" + out
		}
	}
	return out
}

// FindingsCSV 把一批 findings 渲染成 CSV(带 UTF-8 BOM,便于 Excel 正确识别中文)。
// 不含大段 report/evidence 全文,只放摘要类字段;需要全文用 Markdown/JSON 导出。
func FindingsCSV(fs []*db.DBFinding) []byte {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	var buf bytes.Buffer
	buf.WriteString("\xEF\xBB\xBF") // UTF-8 BOM
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"ID", "Name", "Category", "Severity", "Status", "Task", "Discovered At", "Summary", "CVEs", "CVSS v3.1", "CVSS v4.0", "EPSS", "CISA KEV", "Autumn Score", "Autumn Tier", "Ecosystem", "Fixed Version", "Traffic Evidence Count", "Traffic Evidence IDs"})
	for _, f := range items {
		_ = w.Write([]string{
			fmt.Sprintf("%d", f.ID),
			csvSafeCell(findingTitle(f)),
			csvSafeCell(f.VulnClass),
			csvSafeCell(nz(f.Severity, "info")),
			csvSafeCell(nz(f.Status, "pending")),
			csvSafeCell(f.TaskDescription),
			f.CreatedAt.Format("2006-01-02 15:04:05"),
			csvSafeCell(strings.TrimSpace(f.Summary)),
			csvSafeCell(strings.Join(f.CVEIDs, ";")),
			fmt.Sprintf("%.1f", f.CVSSScore),
			fmt.Sprintf("%.1f", f.CVSSV4Score),
			fmt.Sprintf("%.5f", f.EPSSScore),
			fmt.Sprintf("%t", f.IsKEV),
			fmt.Sprintf("%.2f", f.AutumnRiskScore),
			csvSafeCell(f.AutumnPriorityTier),
			csvSafeCell(f.Ecosystem),
			csvSafeCell(f.FixedVersion),
			fmt.Sprint(len(f.TrafficBindings)), findingTrafficIDs(f),
		})
	}
	w.Flush()
	return buf.Bytes()
}

func findingTrafficIDs(f *db.DBFinding) string {
	ids := make([]string, 0, len(f.TrafficBindings))
	for _, b := range f.TrafficBindings {
		ids = append(ids, fmt.Sprint(b.ID))
	}
	return strings.Join(ids, ",")
}

func findingTrafficMarkdown(f *db.DBFinding, attachments bool) string {
	stale := f.Report != "" && f.EvidenceVersion != f.ReportEvidenceVersion
	if len(f.TrafficBindings) == 0 && !stale {
		return ""
	}
	var out strings.Builder
	out.WriteString("\n## Linked Traffic Evidence\n\n")
	fmt.Fprintf(&out, "Evidence version: %d; Bindings: %d.\n\n", f.EvidenceVersion, len(f.TrafficBindings))
	if stale {
		out.WriteString("Evidence has changed; detailed report needs updating.\n\n")
	}
	for i, b := range f.TrafficBindings {
		safeURL := guard.RedactSecrets(strings.ReplaceAll(b.Snapshot.URL, "`", "%60"))
		fmt.Fprintf(&out, "%d. **Evidence #%d · %s** — `%s %s`, status %d\n", i+1, b.ID, b.Role, b.Snapshot.Method, safeURL, b.Snapshot.Status)
		if b.Note != "" {
			fmt.Fprintf(&out, "   %s\n", strings.ReplaceAll(guard.RedactSecrets(b.Note), "\n", "\n   "))
		}
		if attachments {
			fmt.Fprintf(&out, "   [Request](evidence/%d/%d/request.http) · [Response](evidence/%d/%d/response.http)\n", f.ID, b.ID, f.ID, b.ID)
		}
	}
	out.WriteString("\n")
	return out.String()
}
