package surface

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

// ExposureLink models one read-only theoretical dependency or segmentation gap
// between two infrastructure layers based strictly on observed inventory/findings.
type ExposureLink struct {
	ID          int64     `json:"id"`
	TaskID      int64     `json:"task_id"`
	SrcLayer    string    `json:"src_layer"`
	DstLayer    string    `json:"dst_layer"`
	SrcAssetID  *int64    `json:"src_asset_id,omitempty"`
	DstAssetID  *int64    `json:"dst_asset_id,omitempty"`
	Relation    string    `json:"relation"` // resolves_to | fronted_by | exposes | stores_in | reads_config | shares_boundary
	RiskNote    string    `json:"risk_note"`
	ControlGap  string    `json:"control_gap"`
	FindingIDs  []int64   `json:"finding_ids,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

// ChokePoint highlights a defensive control priority across layers.
type ChokePoint struct {
	Layer       string `json:"layer"`
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Mitigation  string `json:"mitigation"`
	FindingRefs int    `json:"finding_refs"`
}

// TaskSurfaceSnapshot is returned by GET /api/tasks/{id}/surface.
type TaskSurfaceSnapshot struct {
	TaskID      int64           `json:"task_id"`
	Layers      []LayerSummary  `json:"layers"`
	DBPosture   []DBPostureItem `json:"db_posture"`
	Links       []ExposureLink  `json:"exposure_links"`
	ChokePoints []ChokePoint    `json:"choke_points"`
}

// BuildExposureGraph constructs read-only cross-layer exposure links and choke points
// from observed assets and findings without performing any probing or lateral actions.
func BuildExposureGraph(taskID int64, assets []*db.Asset, findings []*db.DBFinding) ([]ExposureLink, []ChokePoint) {
	var links []ExposureLink
	seenLink := map[string]bool{}
	addLink := func(l ExposureLink) {
		key := fmt.Sprintf("%s|%s|%s|%v|%v", l.SrcLayer, l.DstLayer, l.Relation, ptrVal(l.SrcAssetID), ptrVal(l.DstAssetID))
		if seenLink[key] {
			return
		}
		seenLink[key] = true
		l.TaskID = taskID
		l.RiskNote = guard.RedactSecrets(l.RiskNote)
		l.ControlGap = guard.RedactSecrets(l.ControlGap)
		if l.FindingIDs == nil {
			l.FindingIDs = []int64{}
		}
		links = append(links, l)
	}

	var dnsAsset, fwAsset, dbAsset, procAsset, fileAsset *db.Asset
	for _, a := range assets {
		ls := ClassifyAssetLayers(a)
		for _, k := range ls {
			switch k {
			case LayerDNS:
				if dnsAsset == nil {
					dnsAsset = a
				}
			case LayerFirewall:
				if fwAsset == nil {
					fwAsset = a
				}
			case LayerDB:
				if dbAsset == nil {
					dbAsset = a
				}
			case LayerProcess:
				if procAsset == nil {
					procAsset = a
				}
			case LayerFiles:
				if fileAsset == nil {
					fileAsset = a
				}
			}
		}
	}

	if dnsAsset != nil && fwAsset != nil {
		addLink(ExposureLink{
			SrcLayer: LayerDNS, DstLayer: LayerFirewall,
			SrcAssetID: &dnsAsset.ID, DstAssetID: &fwAsset.ID,
			Relation:   "resolves_to",
			RiskNote:   "Observed DNS host resolves toward edge/TLS surface; verify no dangling CNAMEs or split-horizon leaks.",
			ControlGap: "Enforce DNSSEC, CAA, and automated dangling-record monitoring.",
		})
	}
	if fwAsset != nil && procAsset != nil {
		addLink(ExposureLink{
			SrcLayer: LayerFirewall, DstLayer: LayerProcess,
			SrcAssetID: &fwAsset.ID, DstAssetID: &procAsset.ID,
			Relation:   "fronted_by",
			RiskNote:   "Edge/firewall layer sits in front of runtime/API services; origin bypass would expose processes directly.",
			ControlGap: "Restrict origin ingress to WAF/CDN egress CIDRs or mutual TLS.",
		})
	}
	if procAsset != nil && dbAsset != nil {
		addLink(ExposureLink{
			SrcLayer: LayerProcess, DstLayer: LayerDB,
			SrcAssetID: &procAsset.ID, DstAssetID: &dbAsset.ID,
			Relation:   "stores_in",
			RiskNote:   "Application/service runtime likely connects to datastore boundary; segment strictly on private subnets.",
			ControlGap: "Enforce least-privilege DB credentials, TLS in transit, and deny-by-default security groups.",
		})
	}
	if fileAsset != nil && procAsset != nil {
		addLink(ExposureLink{
			SrcLayer: LayerFiles, DstLayer: LayerProcess,
			SrcAssetID: &fileAsset.ID, DstAssetID: &procAsset.ID,
			Relation:   "reads_config",
			RiskNote:   "Storage/config/manifest assets may feed runtime processes; exposed files risk credential or topology leakage.",
			ControlGap: "Enable public access blocks, secret scanning in CI, and read-only runtime mounts.",
		})
	}

	// Highlight theoretical risk paths derived strictly from verified/observed findings.
	layerFindings := map[string][]int64{}
	var chokes []ChokePoint
	for _, f := range findings {
		l := ClassifyFindingLayer(f)
		layerFindings[l] = append(layerFindings[l], f.ID)
	}

	if ids := layerFindings[LayerFirewall]; len(ids) > 0 {
		addLink(ExposureLink{
			SrcLayer: LayerFirewall, DstLayer: LayerProcess,
			Relation:   "exposes",
			RiskNote:   fmt.Sprintf("%d edge/TLS/origin finding(s) could weaken perimeter protection in front of app processes.", len(ids)),
			ControlGap: "Tighten WAF/CORS/CSP/TLS policies and remove direct-to-origin exposure.",
			FindingIDs: ids,
		})
		chokes = append(chokes, ChokePoint{
			Layer: LayerFirewall, Severity: "high",
			Title:       "Edge / WAF & Origin Isolation",
			Mitigation:  LayerCatalog[LayerFirewall].DefaultRec,
			FindingRefs: len(ids),
		})
	}
	if ids := layerFindings[LayerFiles]; len(ids) > 0 {
		addLink(ExposureLink{
			SrcLayer: LayerFiles, DstLayer: LayerDB,
			Relation:   "shares_boundary",
			RiskNote:   fmt.Sprintf("%d file/storage/secret finding(s) should be audited for references to DB/service credentials (redacted).", len(ids)),
			ControlGap: "Rotate exposed secrets immediately, purge public configs, and enforce KMS-backed secret injection.",
			FindingIDs: ids,
		})
		chokes = append(chokes, ChokePoint{
			Layer: LayerFiles, Severity: "high",
			Title:       "Config, Storage & Secret Hygiene",
			Mitigation:  LayerCatalog[LayerFiles].DefaultRec,
			FindingRefs: len(ids),
		})
	}
	if ids := layerFindings[LayerDB]; len(ids) > 0 {
		chokes = append(chokes, ChokePoint{
			Layer: LayerDB, Severity: "critical",
			Title:       "Database Access, Encryption & Backup Posture",
			Mitigation:  LayerCatalog[LayerDB].DefaultRec,
			FindingRefs: len(ids),
		})
	}
	if ids := layerFindings[LayerDNS]; len(ids) > 0 {
		chokes = append(chokes, ChokePoint{
			Layer: LayerDNS, Severity: "medium",
			Title:       "DNS Record & Email Auth Controls",
			Mitigation:  LayerCatalog[LayerDNS].DefaultRec,
			FindingRefs: len(ids),
		})
	}
	if ids := layerFindings[LayerProcess]; len(ids) > 0 {
		chokes = append(chokes, ChokePoint{
			Layer: LayerProcess, Severity: "high",
			Title:       "Process / API Patching & Authz Boundaries",
			Mitigation:  LayerCatalog[LayerProcess].DefaultRec,
			FindingRefs: len(ids),
		})
	}

	return links, chokes
}

func ptrVal(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}

// Store persists read-only surface exposure links for a task.
type Store struct {
	DB *db.DB
}

func NewStore(pg *db.DB) *Store { return &Store{DB: pg} }

// ReplaceLinks atomically refreshes surface_exposure_links for taskID.
func (s *Store) ReplaceLinks(ctx context.Context, taskID int64, links []ExposureLink) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM surface_exposure_links WHERE task_id = $1`, taskID); err != nil {
		return err
	}
	for _, l := range links {
		rawFIDs := "[]"
		if len(l.FindingIDs) > 0 {
			if b, err := json.Marshal(l.FindingIDs); err == nil {
				rawFIDs = string(b)
			}
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO surface_exposure_links (
				task_id, src_layer, dst_layer, src_asset_id, dst_asset_id,
				relation, risk_note, control_gap, finding_ids
			) VALUES (
				$1,$2,$3,$4,$5,$6,$7,$8,
				ARRAY(SELECT jsonb_array_elements_text($9::jsonb)::bigint)
			)
		`, taskID, l.SrcLayer, l.DstLayer, l.SrcAssetID, l.DstAssetID,
			l.Relation, guard.RedactSecrets(l.RiskNote), guard.RedactSecrets(l.ControlGap), rawFIDs); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListLinks fetches persisted exposure links for a task.
func (s *Store) ListLinks(ctx context.Context, taskID int64) ([]ExposureLink, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT id, task_id, src_layer, dst_layer, src_asset_id, dst_asset_id,
		       relation, risk_note, control_gap, array_to_json(finding_ids)::text, created_at
		FROM surface_exposure_links
		WHERE task_id = $1
		ORDER BY id ASC
	`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ExposureLink
	for rows.Next() {
		var l ExposureLink
		var fidsRaw string
		if err := rows.Scan(&l.ID, &l.TaskID, &l.SrcLayer, &l.DstLayer, &l.SrcAssetID, &l.DstAssetID,
			&l.Relation, &l.RiskNote, &l.ControlGap, &fidsRaw, &l.CreatedAt); err != nil {
			return nil, err
		}
		var fids []int64
		if fidsRaw != "" {
			_ = json.Unmarshal([]byte(fidsRaw), &fids)
		}
		if fids == nil {
			fids = []int64{}
		}
		l.FindingIDs = fids
		out = append(out, l)
	}
	return out, rows.Err()
}

// EnsureRedactedControl verifies no accidentally unmasked token remains in notes.
func EnsureRedactedControl(s string) string {
	return strings.TrimSpace(guard.RedactSecrets(s))
}
