package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/brain"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/hardening"
	"github.com/Autumn-27/artex/report"
	"github.com/Autumn-27/artex/surface"
	actool "github.com/Autumn-27/norma/tool"
)

// renderBrainSummary injects a compact, zero-error read-only snapshot of the
// task's open brainstorming hypotheses, dynamic hardening baseline, and top
// likelihood × impact theoretical exposure paths into the planner wake-up prompt.
func renderBrainSummary(ctx context.Context, taskID int64, as *db.AssetStore) string {
	pg := DefaultPG
	if pg == nil || taskID <= 0 {
		return ""
	}
	var parts []string
	if hyps, err := brain.NewStore(pg).ListHypotheses(ctx, taskID, "", 100); err == nil && len(hyps) > 0 {
		counts := map[string]int{}
		for _, h := range hyps {
			counts[h.Status]++
		}
		if len(hyps) > 0 {
			var openLines []string
			for _, h := range hyps {
				if h.Status == "brainstormed" && len(openLines) < 5 {
					openLines = append(openLines, fmt.Sprintf("#%d [%s, score=%.1f] %s", h.ID, h.SurfaceLayer, h.PriorityScore, h.Title))
				}
			}
			if len(openLines) > 0 {
				parts = append(parts, "top_open_hypotheses: "+strings.Join(openLines, "; "))
			}
		}
	}
	if fs, err := pg.ListFindingsForExport(db.FindingFilter{TaskID: strconv.FormatInt(taskID, 10)}, nil); err == nil {
		sc := report.BuildHardeningScorecard(fs)
		var gaps []string
		for _, d := range sc.Domains {
			if d.Status != "pass" {
				gaps = append(gaps, fmt.Sprintf("%s=%s(%d)", d.Domain, d.Status, d.FindingsCount))
			}
		}
		if len(gaps) > 0 {
			parts = append(parts, fmt.Sprintf("hardening_score=%d/100 (%d domains) gaps=[%s]", sc.Score, len(sc.Domains), strings.Join(gaps, ", ")))
		} else {
			parts = append(parts, fmt.Sprintf("hardening_score=%d/100 (%d domains; no confirmed domain gaps yet)", sc.Score, len(sc.Domains)))
		}
		if as != nil {
			if assets, aErr := as.QueryByTask(taskID, "", 500, 0); aErr == nil && len(assets) > 0 {
				groups, _ := surface.BuildAssetGroups(assets, fs)
				paths, fixes := surface.BuildExposurePaths(groups, fs)
				if len(paths) > 0 {
					var topP []string
					for i, p := range paths {
						if i >= 3 {
							break
						}
						topP = append(topP, fmt.Sprintf("%s [%s L=%.1fxI=%.1f=%d choke=%s]", p.GroupKey, strings.Join(p.Layers, "→"), p.LikelihoodScore, p.ImpactScore, p.RiskScore, p.ChokePoint))
					}
					parts = append(parts, "top_exposure_paths: "+strings.Join(topP, "; "))
				}
				if len(fixes) > 0 {
					parts = append(parts, fmt.Sprintf("top_choke_point_fix: layer=%s risk_reduced=%d paths=%d", fixes[0].Layer, fixes[0].RiskReduced, fixes[0].PathsImpact))
				}
			}
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "\n\n[Defensive Brain, Exposure Paths & Hardening Feedback Loop]:\n- " + strings.Join(parts, "\n- ")
}

func (t *ToolSet) brainKBSearchTool() actool.CoreTool {
	return readTool(
		"brain_kb_search",
		"Search the redacted defensive knowledge base (kb_documents) using PostgreSQL full-text search for CVE notes, OWASP/CWE guidance, policies, and verified fixes.",
		obj(map[string]any{
			"query": str("Keywords or CVE/CWE/policy identifier (empty lists recent docs)"),
			"limit": intp("Maximum documents to return (default 10, max 50)"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			pg := t.pgHandle()
			if pg == nil {
				return actool.Errorf("defensive brain KB database is unavailable"), nil
			}
			var a struct {
				Query string `json:"query"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if a.Limit <= 0 {
				a.Limit = 10
			}
			docs, err := brain.NewStore(pg).SearchKBDocuments(ctx, strings.TrimSpace(a.Query), a.Limit)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("brain_kb_search failed: %v", err)), nil
			}
			b, _ := json.Marshal(map[string]any{"documents": docs})
			return actool.Text(string(b)), nil
		},
	)
}

func (t *ToolSet) brainCorrelateTool() actool.CoreTool {
	return readTool(
		"brain_correlate",
		"Deterministically correlate one authorized asset with a CVE advisory using Autumn Risk Scoring and false-positive heuristics (no LLM guessing).",
		obj(map[string]any{
			"asset":    map[string]any{"type": "object", "description": "AssetCandidate JSON (id, name, ecosystem, installed_version, exposure, criticality, backport_status, reachable)"},
			"advisory": map[string]any{"type": "object", "description": "AdvisoryInput JSON (cve_id, severity, cvss_v31_score, cvss_v4_score, epss_score, epss_percentile, is_kev, kev_ransomware, fixed_version, patch_available, zero_day_risk)"},
		}, "asset", "advisory"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Asset    brain.AssetCandidate `json:"asset"`
				Advisory brain.AdvisoryInput  `json:"advisory"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid JSON: %v", err)), nil
			}
			res := brain.CorrelateAssetAdvisory(a.Asset, a.Advisory)
			b, _ := json.Marshal(res)
			return actool.Text(string(b)), nil
		},
	)
}

func (t *ToolSet) listHardeningGapsTool() actool.CoreTool {
	return readTool(
		"list_hardening_gaps",
		"Load the declarative enterprise hardening policy packs (policies/hardening/*.yaml) and compare them against this task's confirmed findings to identify uncovered defensive weakspots.",
		obj(map[string]any{
			"include_controls": map[string]any{"type": "boolean", "description": "Include per-domain control IDs/titles (default false for compact output)"},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IncludeControls bool `json:"include_controls"`
			}
			_ = json.Unmarshal(in, &a)
			packs, packErr := hardening.LoadPolicies(hardening.ResolvePoliciesDir())
			out := map[string]any{
				"policy_packs_loaded": len(packs),
			}
			if packErr != nil {
				out["policy_warning"] = packErr.Error()
			}
			if pg := t.pgHandle(); pg != nil {
				filter := db.FindingFilter{}
				if t.taskID > 0 {
					filter.TaskID = strconv.FormatInt(t.taskID, 10)
				}
				if fs, err := pg.ListFindingsForExport(filter, nil); err == nil {
					out["scorecard"] = report.BuildHardeningScorecard(fs)
				}
			}
			if a.IncludeControls {
				out["policies"] = packs
			} else {
				summary := make([]map[string]any, 0, len(packs))
				for _, p := range packs {
					summary = append(summary, map[string]any{
						"slug":     p.Slug,
						"domain":   p.Domain,
						"version":  p.Version,
						"controls": len(p.Controls),
					})
				}
				out["policies"] = summary
			}
			b, _ := json.Marshal(out)
			return actool.Text(string(b)), nil
		},
	)
}

func (t *ToolSet) recordHypothesesTool() actool.CoreTool {
	return t.writeExpTool(
		"record_hypotheses",
		"Record structured brainstorming / weakspot hypotheses across the 5 infrastructure layers (dns, firewall, db, process, files) with deterministic 0-100 priority scoring and KB refs before dispatching Swarm intents.",
		obj(map[string]any{
			"hypotheses": map[string]any{
				"type":        "array",
				"description": "Array of hypothesis items (title, surface_layer, weakspot_class, rationale, exposure, criticality, is_kev, epss_score, policy_severity, confidence, asset_ids, evidence_ids, kb_refs).",
				"items":       map[string]any{"type": "object"},
			},
		}, "hypotheses"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			pg := t.pgHandle()
			if pg == nil || t.taskID <= 0 {
				return actool.Errorf("hypotheses store unavailable for this context"), nil
			}
			var a struct {
				Hypotheses []struct {
					Title          string   `json:"title"`
					SurfaceLayer   string   `json:"surface_layer"`
					WeakspotClass  string   `json:"weakspot_class"`
					Rationale      string   `json:"rationale"`
					Exposure       string   `json:"exposure"`
					Criticality    string   `json:"criticality"`
					IsKEV          bool     `json:"is_kev"`
					EPSSScore      float64  `json:"epss_score"`
					PolicySeverity string   `json:"policy_severity"`
					Confidence     string   `json:"confidence"`
					AssetIDs       []int64  `json:"asset_ids"`
					EvidenceIDs    []int64  `json:"evidence_ids"`
					KBRefs         []string `json:"kb_refs"`
				} `json:"hypotheses"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid JSON: %v", err)), nil
			}
			if len(a.Hypotheses) == 0 {
				return actool.Errorf("hypotheses array cannot be empty"), nil
			}
			store := brain.NewStore(pg)
			existing, _ := store.ListHypotheses(ctx, t.taskID, "", 200)
			seenKeys := make(map[string]brain.Hypothesis, len(existing))
			for _, eh := range existing {
				k := strings.ToLower(strings.TrimSpace(eh.SurfaceLayer)) + "|" + strings.ToLower(strings.TrimSpace(eh.Title))
				seenKeys[k] = eh
			}
			var saved []brain.Hypothesis
			var skipped int
			var errs []string
			for i, item := range a.Hypotheses {
				layer, ok := brain.NormalizeSurfaceLayer(item.SurfaceLayer)
				if !ok {
					errs = append(errs, fmt.Sprintf("[%d] invalid surface_layer %q", i, item.SurfaceLayer))
					continue
				}
				dk := layer + "|" + strings.ToLower(strings.TrimSpace(item.Title))
				if prev, dup := seenKeys[dk]; dup && prev.Status != "refuted" {
					saved = append(saved, prev)
					skipped++
					continue
				}
				score := brain.ScoreHypothesisPriority(layer, item.Exposure, item.Criticality, item.IsKEV, item.EPSSScore, item.Confidence, item.PolicySeverity)
				h, err := store.CreateHypothesis(ctx, brain.Hypothesis{
					TaskID:        t.taskID,
					Title:         item.Title,
					SurfaceLayer:  layer,
					WeakspotClass: item.WeakspotClass,
					Rationale:     item.Rationale,
					PriorityScore: score,
					Confidence:    item.Confidence,
					Status:        "brainstormed",
					AssetIDs:      item.AssetIDs,
					EvidenceIDs:   item.EvidenceIDs,
					KBRefs:        item.KBRefs,
					CreatedBy:     t.worker,
				})
				if err != nil {
					errs = append(errs, fmt.Sprintf("[%d] %v", i, err))
					continue
				}
				seenKeys[dk] = h
				saved = append(saved, h)
			}
			res := map[string]any{"hypotheses": saved, "dedup_skipped": skipped}
			if len(errs) > 0 {
				res["errors"] = errs
			}
			b, _ := json.Marshal(res)
			return actool.Text(string(b)), nil
		},
	)
}

func (t *ToolSet) listHypothesesTool() actool.CoreTool {
	return readTool(
		"list_hypotheses",
		"List structured brainstorming / weakspot hypotheses for this task ordered by deterministic priority score.",
		obj(map[string]any{
			"status": str("Optional filter: brainstormed | dispatched | verified | refuted | deferred"),
			"limit":  intp("Maximum items to return (default 30)"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			pg := t.pgHandle()
			if pg == nil || t.taskID <= 0 {
				return actool.Errorf("hypotheses store unavailable for this context"), nil
			}
			var a struct {
				Status string `json:"status"`
				Limit  int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if a.Limit <= 0 {
				a.Limit = 30
			}
			items, err := brain.NewStore(pg).ListHypotheses(ctx, t.taskID, a.Status, a.Limit)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("list_hypotheses failed: %v", err)), nil
			}
			b, _ := json.Marshal(map[string]any{"hypotheses": items})
			return actool.Text(string(b)), nil
		},
	)
}

func (t *ToolSet) updateHypothesisStatusTool() actool.CoreTool {
	return t.writeExpTool(
		"update_hypothesis_status",
		"Update a brainstorming hypothesis's lifecycle status (brainstormed -> dispatched -> verified | refuted | deferred), confidence, and linked intent/evidence IDs.",
		obj(map[string]any{
			"id":           idp("Hypothesis ID"),
			"status":       map[string]any{"type": "string", "enum": []string{"brainstormed", "dispatched", "verified", "refuted", "deferred"}},
			"confidence":   map[string]any{"type": "string", "enum": []string{"inferred", "observed", "verified", "refuted"}},
			"intent_id":    idp("Optional linked exploration intent ID"),
			"evidence_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Optional evidence/node IDs"},
			"kb_refs":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional KB refs"},
		}, "id", "status"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			pg := t.pgHandle()
			if pg == nil || t.taskID <= 0 {
				return actool.Errorf("hypotheses store unavailable for this context"), nil
			}
			var a struct {
				ID          json.RawMessage `json:"id"`
				Status      string          `json:"status"`
				Confidence  string          `json:"confidence"`
				IntentID    json.RawMessage `json:"intent_id"`
				EvidenceIDs []int64         `json:"evidence_ids"`
				KBRefs      []string        `json:"kb_refs"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid JSON: %v", err)), nil
			}
			hid := pid(a.ID)
			if hid <= 0 {
				return actool.Errorf("id must be a positive hypothesis ID"), nil
			}
			var intentPtr *int64
			if iid := pid(a.IntentID); iid > 0 {
				v := iid
				intentPtr = &v
			}
			updated, err := brain.NewStore(pg).UpdateHypothesisStatus(ctx, t.taskID, hid, a.Status, a.Confidence, intentPtr)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("update_hypothesis_status failed: %v", err)), nil
			}
			return jsonResult(map[string]any{"hypothesis": updated})
		},
	)
}

func (t *ToolSet) proposeKBImprovementTool() actool.CoreTool {
	return t.writeExpTool(
		"propose_kb_improvement",
		"Stage a human-gated DRAFT proposal in knowledge_proposals (kb_note, fp_rule_draft, risk_weight_draft, or prompt_patch). Never auto-applies changes.",
		obj(map[string]any{
			"kind":      str("kb_note | fp_rule_draft | risk_weight_draft | prompt_patch"),
			"rationale": str("Evidence-backed reason for proposing this improvement"),
			"payload":   map[string]any{"type": "object", "description": "Optional structured payload (redacted automatically)"},
		}, "kind", "rationale"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			pg := t.pgHandle()
			if pg == nil {
				return actool.Errorf("defensive brain database unavailable"), nil
			}
			var a struct {
				Kind      string          `json:"kind"`
				Rationale string          `json:"rationale"`
				Payload   json.RawMessage `json:"payload"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid JSON: %v", err)), nil
			}
			p, err := brain.NewStore(pg).CreateProposal(ctx, brain.Proposal{
				Kind:       strings.TrimSpace(a.Kind),
				Rationale:  strings.TrimSpace(a.Rationale),
				Payload:    a.Payload,
				ProposedBy: t.worker,
			})
			if err != nil {
				return actool.Errorf(fmt.Sprintf("propose_kb_improvement failed: %v", err)), nil
			}
			b, _ := json.Marshal(map[string]any{"proposal": p})
			return actool.Text(string(b)), nil
		},
	)
}
