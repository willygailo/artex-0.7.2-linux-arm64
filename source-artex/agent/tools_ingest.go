package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/ingest"
	actool "github.com/Autumn-27/norma/tool"
)

// SetRunDir records this execution's isolated working directory so relative
// paths passed to ingest_scan_output remain strictly confined inside it.
func (t *ToolSet) SetRunDir(dir string) { t.runDir = strings.TrimSpace(dir) }

func (t *ToolSet) ingestScanOutput() actool.CoreTool {
	return writeTool(
		"ingest_scan_output",
		"Parse a scanner output file located strictly inside the current intent working directory (relative path only; rejects traversal and symlinks), redact any secrets, optionally insert scope-gated assets, and record concise structured facts so bulky raw output never floods context.\n"+
			"Supported formats: "+strings.Join(ingest.SupportedFormats, ", ")+".",
		obj(map[string]any{
			"format": map[string]any{
				"type":        "string",
				"enum":        ingest.SupportedFormats,
				"description": "Output format identifier",
			},
			"path":               str("Relative path inside the current working directory (e.g., disc-out/ffuf.json or nuclei.jsonl)"),
			"auto_insert_assets": map[string]any{"type": "boolean", "description": "When true (default), insert extracted in-scope assets through the asset gate / RoE audit."},
			"max_facts":          intp("Maximum number of individual facts to record (default 50, max 200)"),
		}, "format", "path"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Format           string `json:"format"`
				Path             string `json:"path"`
				AutoInsertAssets *bool  `json:"auto_insert_assets"`
				MaxFacts         int    `json:"max_facts"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			if t.runDir == "" {
				return actool.Errorf("ingest_scan_output requires an active intent working directory"), nil
			}
			maxFacts := a.MaxFacts
			if maxFacts <= 0 {
				maxFacts = 50
			}
			if maxFacts > 200 {
				maxFacts = 200
			}
			res, err := ingest.ParseFile(t.runDir, a.Format, a.Path, ingest.Options{MaxFacts: maxFacts})
			if err != nil {
				return actool.Errorf(fmt.Sprintf("ingest failed: %v", err)), nil
			}

			autoAssets := true
			if a.AutoInsertAssets != nil {
				autoAssets = *a.AutoInsertAssets
			}
			assetSummary := ""
			if autoAssets && t.as != nil && len(res.Assets) > 0 {
				items := make([]map[string]any, 0, len(res.Assets))
				for _, ac := range res.Assets {
					m := map[string]any{"type": ac.Type}
					if ac.Domain != "" {
						m["domain"] = ac.Domain
					}
					if ac.IP != "" {
						if ac.Type == "service" {
							m["service_ip"] = ac.IP
						} else {
							m["ip"] = ac.IP
						}
					}
					if ac.URL != "" {
						m["url"] = ac.URL
					}
					if ac.Port > 0 {
						m["port"] = ac.Port
					}
					if ac.Proto != "" {
						m["proto"] = ac.Proto
					}
					if ac.ServiceName != "" {
						m["service_name"] = ac.ServiceName
					}
					if ac.PageTitle != "" {
						m["page_title"] = ac.PageTitle
					}
					if ac.StatusCode != nil {
						m["status_code"] = *ac.StatusCode
					}
					if len(ac.Technologies) > 0 {
						m["technologies"] = ac.Technologies
					}
					if ac.RecordType != "" {
						m["record_type"] = ac.RecordType
					}
					if len(ac.RecordValue) > 0 {
						m["record_value"] = ac.RecordValue
					}
					items = append(items, m)
				}
				rawAssets, _ := json.Marshal(map[string]any{"assets": items})
				ar, err := t.insertAssets().Call(ctx, rawAssets, nil)
				if err != nil {
					assetSummary = "asset insert error: " + err.Error()
				} else if len(ar.Content) > 0 {
					assetSummary = ar.Content[0].Text
				}
			}

			factsRecorded := 0
			factErrors := 0
			if t.ts != nil {
				for _, f := range res.Facts {
					if _, err := t.recordOneFact(factItem{
						Summary:    f.Summary,
						Detail:     f.Detail,
						Evidence:   f.Evidence,
						Confidence: "observed",
					}, t.ownerNode); err != nil {
						factErrors++
						continue
					}
					factsRecorded++
				}
			}

			sample := make([]string, 0, min(10, len(res.Facts)))
			for i := 0; i < len(res.Facts) && i < 10; i++ {
				sample = append(sample, res.Facts[i].Summary)
			}
			out := map[string]any{
				"format":               res.Format,
				"path":                 res.Path,
				"total_items":          res.TotalItems,
				"assets_extracted":     len(res.Assets),
				"components_extracted": len(res.Components),
				"cves_extracted":       len(res.CVEs),
				"facts_recorded":       factsRecorded,
				"fact_errors":          factErrors,
				"stats":                res.Stats,
				"truncated":            res.Truncated,
				"sample_summaries":     sample,
			}
			if pg := t.pgHandle(); pg != nil && len(res.Components) > 0 && (a.Format == "syft-cyclonedx" || a.Format == "spdx-json") {
				doc := db.SBOMDocument{Name: a.Path, Format: a.Format}
				if t.taskID > 0 {
					v := t.taskID
					doc.TaskID = &v
				}
				comps := make([]db.AssetComponent, 0, len(res.Components))
				for _, c := range res.Components {
					comps = append(comps, db.AssetComponent{
						Ecosystem: c.Ecosystem, Name: c.Name, Version: c.Version,
						PURL: c.PURL, CPE: c.CPE, PkgType: c.PkgType, License: c.License,
					})
				}
				var rawBytes []byte
				if safePath, err := ingest.ResolveSafePath(t.runDir, a.Path); err == nil {
					if rb, err := os.ReadFile(safePath); err == nil && len(rb) <= ingest.DefaultMaxFileBytes {
						rawBytes = rb
						sum := sha256.Sum256(rb)
						doc.SHA256 = hex.EncodeToString(sum[:])
					}
				}
				if saved, err := pg.SaveSBOMWithComponents(doc, rawBytes, comps); err == nil {
					out["sbom_id"] = saved.ID
				}
			}
			if assetSummary != "" {
				out["asset_gate_summary"] = assetSummary
			}
			if len(res.Warnings) > 0 {
				out["warnings"] = res.Warnings
			}
			return jsonResult(out)
		},
	)
}
