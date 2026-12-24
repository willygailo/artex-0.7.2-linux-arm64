package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/cveintel"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/ingest"
	actool "github.com/Autumn-27/norma/tool"
)

// DefaultCVEIntel is wired by server startup so every ToolSet gains access to
// the rate-limited, cached multi-source CVE Intelligence service.
var DefaultCVEIntel *cveintel.Service

// DefaultPG is wired by server startup for SBOM/CVE/remediation tool calls.
var DefaultPG *db.DB

func (t *ToolSet) cveSvc() *cveintel.Service {
	if t.cveIntel != nil {
		return t.cveIntel
	}
	if DefaultCVEIntel != nil {
		return DefaultCVEIntel
	}
	return cveintel.NewService(t.pgHandle(), cveintel.DefaultConfig())
}

func (t *ToolSet) pgHandle() *db.DB {
	if t.pg != nil {
		return t.pg
	}
	return DefaultPG
}

func (t *ToolSet) cveLookupTool() actool.CoreTool {
	return readTool(
		"cve_lookup",
		"Look up a CVE across NVD API v2.0, MITRE CVE.org, GHSA, FIRST EPSS, and cached CISA KEV status (cache-first, rate-limited, untrusted-data safe).",
		obj(map[string]any{
			"cve_id":        str("CVE identifier (e.g., CVE-2024-3094)"),
			"force_refresh": map[string]any{"type": "boolean", "description": "Bypass cache TTL when online"},
		}, "cve_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				CVEID        string `json:"cve_id"`
				ForceRefresh bool   `json:"force_refresh"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			entry, warnings, err := t.cveSvc().LookupCVE(ctx, a.CVEID, a.ForceRefresh)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"cve": entry, "warnings": warnings})
		},
	)
}

func (t *ToolSet) cveBatchEnrichTool() actool.CoreTool {
	return writeTool(
		"cve_batch_enrich",
		"Enrich one or more findings with NVD/CVE.org/KEV/OSV/GHSA/EPSS intelligence, link finding_cves, and recompute Autumn Risk Scores & SLAs.",
		obj(map[string]any{
			"finding_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Standalone finding IDs to enrich"},
			"exposure":    str("Optional asset exposure override: external|internal|isolated"),
			"criticality": str("Optional asset criticality override: critical|high|medium|low"),
		}, "finding_ids"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingIDs  []int64 `json:"finding_ids"`
				Exposure    string  `json:"exposure"`
				Criticality string  `json:"criticality"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			pg := t.pgHandle()
			if pg == nil {
				return actool.Errorf("database unavailable"), nil
			}
			svc := t.cveSvc()
			updated := 0
			results := []map[string]any{}
			warnings := []string{}
			for _, fid := range a.FindingIDs {
				f, err := pg.GetFinding(fid)
				if err != nil {
					warnings = append(warnings, fmt.Sprintf("finding #%d lookup error: %v", fid, err))
					continue
				}
				if f == nil {
					warnings = append(warnings, fmt.Sprintf("finding #%d not found", fid))
					continue
				}
				cves := append([]string(nil), f.CVEIDs...)
				if len(cves) == 0 {
					cves = cveintel.ExtractCVEIDs(f.Name + " " + f.Summary + " " + f.Evidence)
				}
				var merged *cveintel.IntelEntry
				lookupErrs := 0
				for _, cid := range cves {
					ent, _, err := svc.LookupCVE(ctx, cid, false)
					if err != nil {
						lookupErrs++
						warnings = append(warnings, fmt.Sprintf("finding #%d %s lookup failed: %v", fid, cid, err))
						continue
					}
					if ent != nil {
						_ = pg.LinkFindingCVE(db.FindingCVELink{
							FindingID:       fid,
							CVEID:           ent.CVEID,
							AffectedVersion: f.AffectedVersion,
							FixedVersion:    firstNonEmpty(ent.FixedVersions),
							MatchSource:     "cve_batch_enrich",
							IsPrimary:       cid == cves[0],
						})
						merged = cveintel.MergeEntries(merged, ent)
					}
				}
				// Never overwrite existing risk/KEV/ZeroDay fields if every upstream lookup failed.
				if merged == nil && len(cves) > 0 && lookupErrs == len(cves) {
					continue
				}
				riskIn := cveintel.AutumnRiskInput{
					Severity:             f.Severity,
					CVSSV31Score:         f.CVSSScore,
					CVSSV4Score:          f.CVSSV4Score,
					EPSSScore:            f.EPSSScore,
					EPSSPercentile:       f.EPSSPercentile,
					IsKEV:                f.IsKEV,
					KEVRansomware:        f.KEVRansomware,
					Exposure:             a.Exposure,
					Criticality:          a.Criticality,
					ProofGrade:           f.ProofGrade,
					PatchAvailable:       f.PatchAvailable,
					FixedVersion:         f.FixedVersion,
					ZeroDayRisk:          f.ZeroDayRisk,
					CompensatingControls: f.CompensatingControls,
				}
				upd := db.FindingCVEEnrichUpdate{CVEIDs: cves}
				if merged != nil {
					riskIn.CVSSV31Score = maxFloat(riskIn.CVSSV31Score, merged.CVSSV31Score)
					riskIn.CVSSV4Score = maxFloat(riskIn.CVSSV4Score, merged.CVSSV4Score)
					riskIn.EPSSScore = maxFloat(riskIn.EPSSScore, merged.EPSSScore)
					riskIn.EPSSPercentile = maxFloat(riskIn.EPSSPercentile, merged.EPSSPercentile)
					riskIn.IsKEV = riskIn.IsKEV || merged.IsKEV
					if merged.KEVRansomware != "" {
						riskIn.KEVRansomware = merged.KEVRansomware
					}
					fix := firstNonEmpty(merged.FixedVersions)
					if fix != "" {
						riskIn.FixedVersion = fix
						riskIn.PatchAvailable = true
					}
					riskIn.ZeroDayRisk = merged.ZeroDayRisk
					upd.CPEURIs = merged.CPEURIs
					upd.CWEID = firstNonEmpty(merged.CWEIDs)
					upd.CVSSV31Vector = merged.CVSSV31Vector
					upd.CVSSV31Score = merged.CVSSV31Score
					upd.CVSSV4Vector = merged.CVSSV4Vector
					upd.CVSSV4Score = merged.CVSSV4Score
					upd.EPSSScore = merged.EPSSScore
					upd.EPSSPercentile = merged.EPSSPercentile
					upd.IsKEV = merged.IsKEV
					upd.KEVDueDate = merged.KEVDueDate
					upd.KEVRansomware = merged.KEVRansomware
					upd.FixedVersion = fix
					upd.PatchAvailable = fix != ""
					upd.Ecosystem = firstNonEmpty(merged.Ecosystems)
				}
				scored := cveintel.ScoreAutumnRisk(riskIn)
				due := time.Now().UTC().Add(time.Duration(scored.SLAHours) * time.Hour)
				upd.CVSSVersionUsed = scored.CVSSVersionUsed
				upd.AutumnRiskScore = scored.Score
				upd.AutumnTier = scored.Tier
				upd.ZeroDayRisk = scored.ZeroDayRisk
				upd.SLADueAt = &due
				if err := pg.UpdateFindingCVEIntel(fid, upd); err == nil {
					updated++
					results = append(results, map[string]any{
						"finding_id": fid, "cves": cves,
						"autumn_score": scored.Score, "tier": scored.Tier,
						"is_kev": riskIn.IsKEV, "epss": riskIn.EPSSScore,
					})
				}
			}
			return jsonResult(map[string]any{"updated": updated, "results": results, "warnings": warnings})
		},
	)
}

func (t *ToolSet) osvQueryTool() actool.CoreTool {
	return readTool(
		"osv_query",
		"Query OSV.dev for known vulnerabilities and fixed versions matching a package ecosystem, name, version, or PURL.",
		obj(map[string]any{
			"ecosystem": str("Package ecosystem (PyPI, npm, Maven, Packagist, Go, Debian, Ubuntu, Alpine, Android)"),
			"package":   str("Package name"),
			"version":   str("Installed version"),
			"purl":      str("Optional Package URL (overrides ecosystem/package/version)"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Ecosystem string `json:"ecosystem"`
				Package   string `json:"package"`
				Version   string `json:"version"`
				PURL      string `json:"purl"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			vulns, err := t.cveSvc().QueryOSV(ctx, a.Ecosystem, a.Package, a.Version, a.PURL)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"count": len(vulns), "vulns": vulns})
		},
	)
}

func (t *ToolSet) kevCheckTool() actool.CoreTool {
	return readTool(
		"kev_check",
		"Check whether one or more CVE IDs appear in the cached CISA Known Exploited Vulnerabilities (KEV) catalog.",
		obj(map[string]any{
			"cve_ids": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		}, "cve_ids"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				CVEIDs []string `json:"cve_ids"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			pg := t.pgHandle()
			if pg == nil {
				return actool.Errorf("database unavailable"), nil
			}
			out := []map[string]any{}
			for _, id := range a.CVEIDs {
				rec, _ := pg.GetCVEIntel(id)
				if rec != nil && rec.IsKEV {
					out = append(out, map[string]any{
						"cve_id": rec.CVEID, "is_kev": true, "due_date": rec.KEVDueDate,
						"ransomware": rec.KEVRansomware, "action": rec.KEVAction,
					})
				} else {
					out = append(out, map[string]any{"cve_id": strings.ToUpper(id), "is_kev": false})
				}
			}
			return jsonResult(map[string]any{"results": out})
		},
	)
}

func (t *ToolSet) epssLookupTool() actool.CoreTool {
	return readTool(
		"epss_lookup",
		"Fetch FIRST EPSS exploitation probability and percentile for up to 100 CVE IDs.",
		obj(map[string]any{
			"cve_ids": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		}, "cve_ids"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				CVEIDs []string `json:"cve_ids"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			res, err := t.cveSvc().FetchEPSS(ctx, a.CVEIDs)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"scores": res})
		},
	)
}

func (t *ToolSet) scoreAutumnRiskTool() actool.CoreTool {
	return readTool(
		"score_autumn_risk",
		"Compute the deterministic Autumn Composite Risk Score (0-100), P0-P4 tier, SLA window, and rationale from CVSS v3.1/v4.0, EPSS, KEV, exposure, criticality, proof grade, and compensating controls.",
		obj(map[string]any{
			"severity":              str("critical|high|medium|low"),
			"cvss_v31_score":        map[string]any{"type": "number"},
			"cvss_v4_score":         map[string]any{"type": "number"},
			"epss_score":            map[string]any{"type": "number"},
			"epss_percentile":       map[string]any{"type": "number"},
			"is_kev":                map[string]any{"type": "boolean"},
			"kev_ransomware":        str("Known|Unknown"),
			"exposure":              str("external|internal|isolated"),
			"criticality":           str("critical|high|medium|low"),
			"proof_grade":           str("strong|moderate|weak"),
			"patch_available":       map[string]any{"type": "boolean"},
			"fixed_version":         str("Fixed version if published"),
			"zero_day_risk":         map[string]any{"type": "boolean"},
			"compensating_controls": str("Documented interim/compensating controls"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a cveintel.AutumnRiskInput
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(cveintel.ScoreAutumnRisk(a))
		},
	)
}

func (t *ToolSet) correlateCVEsTool() actool.CoreTool {
	return readTool(
		"correlate_cves",
		"Detect duplicate CVEs attached to multiple findings inside a task so duplicates can be consolidated cleanly.",
		obj(map[string]any{
			"task_id": idp("Task ID (defaults to current task)"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID json.RawMessage `json:"task_id"`
			}
			_ = json.Unmarshal(in, &a)
			tid := pid(a.TaskID)
			if tid <= 0 {
				tid = t.taskID
			}
			pg := t.pgHandle()
			if pg == nil {
				return actool.Errorf("database unavailable"), nil
			}
			dups, err := pg.ListDuplicateCVEFindingGroups(tid)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"task_id": tid, "duplicate_groups": dups})
		},
	)
}

func (t *ToolSet) sbomIngestTool() actool.CoreTool {
	return writeTool(
		"sbom_ingest",
		"Safely parse a CycloneDX or SPDX JSON SBOM inside the current working directory and persist all software components into sbom_documents and asset_components.",
		obj(map[string]any{
			"format":   map[string]any{"type": "string", "enum": []string{"syft-cyclonedx", "spdx-json"}},
			"path":     str("Relative path inside intent working directory"),
			"name":     str("Display name for this SBOM"),
			"asset_id": idp("Optional asset ID to associate with this SBOM"),
		}, "format", "path"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Format  string          `json:"format"`
				Path    string          `json:"path"`
				Name    string          `json:"name"`
				AssetID json.RawMessage `json:"asset_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t.runDir == "" {
				return actool.Errorf("sbom_ingest requires an active intent working directory"), nil
			}
			pg := t.pgHandle()
			if pg == nil {
				return actool.Errorf("database unavailable"), nil
			}
			full, err := ingest.ResolveSafePath(t.runDir, a.Path)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			raw, err := os.ReadFile(full)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			res, err := ingest.ParseBytes(a.Format, a.Path, raw, ingest.Options{})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			sum := sha256.Sum256(raw)
			doc := db.SBOMDocument{
				Name:   strings.TrimSpace(a.Name),
				Format: a.Format,
				SHA256: hex.EncodeToString(sum[:]),
			}
			if doc.Name == "" {
				doc.Name = a.Path
			}
			if t.taskID > 0 {
				v := t.taskID
				doc.TaskID = &v
			}
			if aid := pid(a.AssetID); aid > 0 {
				doc.AssetID = &aid
			}
			comps := make([]db.AssetComponent, 0, len(res.Components))
			for _, c := range res.Components {
				comps = append(comps, db.AssetComponent{
					Ecosystem: c.Ecosystem, Name: c.Name, Version: c.Version,
					PURL: c.PURL, CPE: c.CPE, PkgType: c.PkgType, License: c.License,
				})
			}
			saved, err := pg.SaveSBOMWithComponents(doc, raw, comps)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"sbom": saved, "components_saved": len(comps), "stats": res.Stats})
		},
	)
}

func (t *ToolSet) sbomDiffTool() actool.CoreTool {
	return readTool(
		"sbom_diff",
		"Compare two persisted SBOM documents (from_id -> to_id) to identify added, removed, and version-changed components.",
		obj(map[string]any{
			"from_id": idp("Baseline SBOM document ID"),
			"to_id":   idp("Comparison SBOM document ID"),
		}, "from_id", "to_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FromID json.RawMessage `json:"from_id"`
				ToID   json.RawMessage `json:"to_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			fromID, toID := pid(a.FromID), pid(a.ToID)
			if fromID <= 0 || toID <= 0 {
				return actool.Errorf("from_id and to_id must be positive SBOM IDs"), nil
			}
			pg := t.pgHandle()
			if pg == nil {
				return actool.Errorf("database unavailable"), nil
			}
			diff, err := pg.DiffSBOMDocuments(fromID, toID)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("sbom_diff failed: %v", err)), nil
			}
			return jsonResult(diff)
		},
	)
}

func (t *ToolSet) updateRemediationTool() actool.CoreTool {
	return writeTool(
		"update_remediation",
		"Create or update the remediation tracking record (owner, ticket, target patch version, backport status, hardening, mitigations, compensating controls, regression notes) for a standalone finding.",
		obj(map[string]any{
			"finding_id":            idp("Standalone finding ID"),
			"state":                 map[string]any{"type": "string", "enum": []string{"open", "in_progress", "mitigated", "patched", "verified", "accepted", "wont_fix"}},
			"owner":                 str("Assigned team or engineer"),
			"ticket_ref":            str("Ticket/issue reference"),
			"target_version":        str("Target fixed/patched version"),
			"patch_url":             str("Vendor patch/advisory URL"),
			"patch_available":       map[string]any{"type": "boolean"},
			"backport_status":       str("unknown|backported|not_backported|upstream_only"),
			"hardening_actions":     str("Configuration hardening steps"),
			"mitigation_steps":      str("Interim mitigation steps"),
			"compensating_controls": str("Compensating controls reducing residual risk"),
			"regression_notes":      str("Post-patch regression test observations"),
		}, "finding_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID            json.RawMessage `json:"finding_id"`
				State                string          `json:"state"`
				Owner                string          `json:"owner"`
				TicketRef            string          `json:"ticket_ref"`
				TargetVersion        string          `json:"target_version"`
				PatchURL             string          `json:"patch_url"`
				PatchAvailable       bool            `json:"patch_available"`
				BackportStatus       string          `json:"backport_status"`
				HardeningActions     string          `json:"hardening_actions"`
				MitigationSteps      string          `json:"mitigation_steps"`
				CompensatingControls string          `json:"compensating_controls"`
				RegressionNotes      string          `json:"regression_notes"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			fid := pid(a.FindingID)
			if fid <= 0 {
				return actool.Errorf("finding_id must be a positive standalone finding ID"), nil
			}
			pg := t.pgHandle()
			if pg == nil {
				return actool.Errorf("database unavailable"), nil
			}
			saved, err := pg.UpsertRemediation(db.RemediationRecord{
				FindingID:            fid,
				State:                a.State,
				Owner:                a.Owner,
				TicketRef:            a.TicketRef,
				TargetVersion:        a.TargetVersion,
				PatchURL:             a.PatchURL,
				PatchAvailable:       a.PatchAvailable || strings.TrimSpace(a.TargetVersion) != "",
				BackportStatus:       a.BackportStatus,
				HardeningActions:     a.HardeningActions,
				MitigationSteps:      a.MitigationSteps,
				CompensatingControls: a.CompensatingControls,
				RegressionNotes:      a.RegressionNotes,
			})
			if err != nil {
				return actool.Errorf(fmt.Sprintf("update_remediation failed: %v", err)), nil
			}
			return jsonResult(saved)
		},
	)
}

func firstNonEmpty(xs []string) string {
	for _, s := range xs {
		if t := strings.TrimSpace(s); t != "" {
			return t
		}
	}
	return ""
}

func maxFloat(a, b float64) float64 {
	if b > a {
		return b
	}
	return a
}
