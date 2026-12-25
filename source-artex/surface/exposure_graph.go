package surface

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"sort"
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

// AssetGroup aggregates observed assets by root domain, company, or subnet
// (/24 IPv4, /64 IPv6) with per-layer posture counts for read-only topology triage.
type AssetGroup struct {
	Key         string         `json:"key"`
	Kind        string         `json:"kind"` // root_domain | company | subnet | other
	Label       string         `json:"label"`
	AssetCount  int            `json:"asset_count"`
	LayerCounts map[string]int `json:"layer_counts"`
	Ports       []int          `json:"ports,omitempty"`
	HighestSev  string         `json:"highest_severity,omitempty"`
	RiskScore   int            `json:"risk_score"`
}

// ExposurePath models a read-only theoretical multi-hop defensive risk path
// across infrastructure layers inside one asset group (zero live chaining).
type ExposurePath struct {
	GroupKey          string   `json:"group_key"`
	Layers            []string `json:"layers"`
	LikelihoodScore   float64  `json:"likelihood_score"` // 0.0-10.0 deterministic
	ImpactScore       float64  `json:"impact_score"`     // 0.0-10.0 deterministic
	RiskScore         int      `json:"risk_score"`       // round(likelihood * impact), 0-100
	HasKEV            bool     `json:"has_kev,omitempty"`
	LikelihoodDrivers []string `json:"likelihood_drivers,omitempty"`
	ImpactDrivers     []string `json:"impact_drivers,omitempty"`
	ChainNarrative    string   `json:"chain_narrative,omitempty"`
	FindingIDs        []int64  `json:"finding_ids,omitempty"`
	ChokePoint        string   `json:"choke_point"`
	Remediation       string   `json:"remediation"`
}

// ChokePointFix ranks single remediation actions eliminating the most theoretical paths.
type ChokePointFix struct {
	Layer       string `json:"layer"`
	PathsImpact int    `json:"paths_impacted"`
	RiskReduced int    `json:"risk_reduced"`
	Priority    string `json:"priority"`
	Action      string `json:"action"`
}

// TaskSurfaceSnapshot is returned by GET /api/tasks/{id}/surface.
type TaskSurfaceSnapshot struct {
	TaskID        int64           `json:"task_id"`
	Layers        []LayerSummary  `json:"layers"`
	DBPosture     []DBPostureItem `json:"db_posture"`
	Links         []ExposureLink  `json:"exposure_links"`
	ChokePoints   []ChokePoint    `json:"choke_points"`
	Groups        []AssetGroup    `json:"groups,omitempty"`
	EdgesByGroup  map[string]int  `json:"edges_by_group,omitempty"`
	ExposurePaths []ExposurePath  `json:"exposure_paths,omitempty"`
	TopFixes      []ChokePointFix `json:"top_fixes,omitempty"`
}

func subnetKeyForIP(raw string) string {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.0/24", v4[0], v4[1], v4[2])
	}
	mask := net.CIDRMask(64, 128)
	return (&net.IPNet{IP: ip.Mask(mask), Mask: mask}).String()
}

// BuildAssetGroups deterministically groups observed assets and summarizes
// layers, open ports, and risk severity without performing any probing.
func BuildAssetGroups(assets []*db.Asset, findings []*db.DBFinding) ([]AssetGroup, map[string]int) {
	type agg struct {
		g     AssetGroup
		ports map[int]bool
		hi    int
	}
	byKey := map[string]*agg{}
	ensure := func(kind, label string) *agg {
		k := kind + ":" + label
		if a, ok := byKey[k]; ok {
			return a
		}
		x := &agg{
			g:     AssetGroup{Key: k, Kind: kind, Label: guard.RedactSecrets(label), LayerCounts: map[string]int{}},
			ports: map[int]bool{},
		}
		byKey[k] = x
		return x
	}
	for _, a := range assets {
		if a == nil {
			continue
		}
		var groupKeys []*agg
		if rd := strings.ToLower(strings.TrimSpace(a.RootDomain)); rd != "" {
			groupKeys = append(groupKeys, ensure("root_domain", rd))
		}
		if a.CompanyID != nil && *a.CompanyID > 0 {
			groupKeys = append(groupKeys, ensure("company", fmt.Sprintf("company-%d", *a.CompanyID)))
		}
		if sub := subnetKeyForIP(a.IP); sub != "" {
			groupKeys = append(groupKeys, ensure("subnet", sub))
		}
		if len(groupKeys) == 0 {
			groupKeys = append(groupKeys, ensure("other", "unclassified"))
		}
		ls := ClassifyAssetLayers(a)
		for _, ag := range groupKeys {
			ag.g.AssetCount++
			for _, l := range ls {
				ag.g.LayerCounts[l]++
			}
			if a.Port != nil && *a.Port > 0 {
				ag.ports[*a.Port] = true
			}
		}
	}
	for _, f := range findings {
		if f == nil {
			continue
		}
		r := db.SeverityRank(f.Severity)
		fl := ClassifyFindingLayer(f)
		for _, ag := range byKey {
			if ag.g.LayerCounts[fl] == 0 {
				continue
			}
			if r > ag.hi {
				ag.hi = r
				ag.g.HighestSev = strings.ToLower(f.Severity)
			}
			ag.g.RiskScore += r * 10
		}
	}
	groups := make([]AssetGroup, 0, len(byKey))
	edges := make(map[string]int, len(byKey))
	for k, ag := range byKey {
		if ag.g.RiskScore > 100 {
			ag.g.RiskScore = 100
		}
		if len(ag.ports) > 0 {
			ps := make([]int, 0, len(ag.ports))
			for p := range ag.ports {
				ps = append(ps, p)
			}
			sort.Ints(ps)
			if len(ps) > 32 {
				ps = ps[:32]
			}
			ag.g.Ports = ps
		}
		edges[k] = max(0, len(ag.g.LayerCounts)-1)
		groups = append(groups, ag.g)
	}
	sort.Slice(groups, func(i, j int) bool {
		if groups[i].RiskScore != groups[j].RiskScore {
			return groups[i].RiskScore > groups[j].RiskScore
		}
		return groups[i].Key < groups[j].Key
	})
	return groups, edges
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

	// Build deterministic cross-layer links per asset group (root_domain, subnet,
	// or company fallback) so unrelated hosts never cross-link in the topology map.
	groupedAssets := map[string][]*db.Asset{}
	for _, a := range assets {
		if a == nil {
			continue
		}
		gKey := "other:unclassified"
		if rd := strings.ToLower(strings.TrimSpace(a.RootDomain)); rd != "" {
			gKey = "root_domain:" + rd
		} else if sub := subnetKeyForIP(a.IP); sub != "" {
			gKey = "subnet:" + sub
		} else if a.CompanyID != nil && *a.CompanyID > 0 {
			gKey = fmt.Sprintf("company:company-%d", *a.CompanyID)
		}
		groupedAssets[gKey] = append(groupedAssets[gKey], a)
	}
	groupKeys := make([]string, 0, len(groupedAssets))
	for k := range groupedAssets {
		groupKeys = append(groupKeys, k)
	}
	sort.Strings(groupKeys)
	for _, gKey := range groupKeys {
		var dnsAsset, fwAsset, dbAsset, procAsset, fileAsset *db.Asset
		for _, a := range groupedAssets[gKey] {
			for _, k := range ClassifyAssetLayers(a) {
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
				RiskNote:   fmt.Sprintf("[%s] Observed DNS host resolves toward edge/TLS surface; verify no dangling CNAMEs or split-horizon leaks.", gKey),
				ControlGap: "Enforce DNSSEC, CAA, and automated dangling-record monitoring.",
			})
		}
		if fwAsset != nil && procAsset != nil {
			addLink(ExposureLink{
				SrcLayer: LayerFirewall, DstLayer: LayerProcess,
				SrcAssetID: &fwAsset.ID, DstAssetID: &procAsset.ID,
				Relation:   "fronted_by",
				RiskNote:   fmt.Sprintf("[%s] Edge/firewall layer sits in front of runtime/API services; origin bypass would expose processes directly.", gKey),
				ControlGap: "Restrict origin ingress to WAF/CDN egress CIDRs or mutual TLS.",
			})
		}
		if procAsset != nil && dbAsset != nil {
			addLink(ExposureLink{
				SrcLayer: LayerProcess, DstLayer: LayerDB,
				SrcAssetID: &procAsset.ID, DstAssetID: &dbAsset.ID,
				Relation:   "stores_in",
				RiskNote:   fmt.Sprintf("[%s] Application/service runtime likely connects to datastore boundary; segment strictly on private subnets.", gKey),
				ControlGap: "Enforce least-privilege DB credentials, TLS in transit, and deny-by-default security groups.",
			})
		}
		if fileAsset != nil && procAsset != nil {
			addLink(ExposureLink{
				SrcLayer: LayerFiles, DstLayer: LayerProcess,
				SrcAssetID: &fileAsset.ID, DstAssetID: &procAsset.ID,
				Relation:   "reads_config",
				RiskNote:   fmt.Sprintf("[%s] Storage/config/manifest assets may feed runtime processes; exposed files risk credential or topology leakage.", gKey),
				ControlGap: "Enable public access blocks, secret scanning in CI, and read-only runtime mounts.",
			})
		}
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

// BuildExposurePaths derives read-only theoretical multi-hop risk paths per
// AssetGroup scored by deterministic likelihood × impact (0-100), and ranks
// single defensive choke-point fixes by cumulative risk reduced (zero lateral movement).
func BuildExposurePaths(groups []AssetGroup, findings []*db.DBFinding) ([]ExposurePath, []ChokePointFix) {
	canonicalOrder := []string{LayerDNS, LayerFirewall, LayerProcess, LayerFiles, LayerDB}
	sevByLayer := map[string]int{}
	kevByLayer := map[string]bool{}
	fidsByLayer := map[string][]int64{}
	findingsByLayer := map[string][]*db.DBFinding{}
	for _, f := range findings {
		if f == nil {
			continue
		}
		l := ClassifyFindingLayer(f)
		sevByLayer[l] += db.SeverityRank(f.Severity) * 10
		fidsByLayer[l] = append(fidsByLayer[l], f.ID)
		findingsByLayer[l] = append(findingsByLayer[l], f)
		if f.IsKEV {
			kevByLayer[l] = true
		}
	}

	var paths []ExposurePath
	impact := map[string]int{}
	riskReduced := map[string]int{}
	for _, g := range groups {
		var chain []string
		hasKEV := false
		var fids []int64
		var chainFindings []*db.DBFinding
		seenF := map[int64]bool{}
		for _, l := range canonicalOrder {
			if g.LayerCounts[l] > 0 {
				chain = append(chain, l)
				if kevByLayer[l] {
					hasKEV = true
				}
				for _, fid := range fidsByLayer[l] {
					if !seenF[fid] {
						seenF[fid] = true
						fids = append(fids, fid)
					}
				}
				chainFindings = append(chainFindings, findingsByLayer[l]...)
			}
		}
		if len(chain) < 2 {
			continue
		}

		// Deduplicate chainFindings by ID while preserving order.
		dedupFindings := make([]*db.DBFinding, 0, len(chainFindings))
		seenFID := map[int64]bool{}
		for _, f := range chainFindings {
			if f.ID > 0 && seenFID[f.ID] {
				continue
			}
			if f.ID > 0 {
				seenFID[f.ID] = true
			}
			dedupFindings = append(dedupFindings, f)
		}

		// Deterministic Likelihood (0.0–10.0)
		likelihood := 1.5
		var lDrivers []string
		var maxEPSS float64
		bestProof := 0 // 0=none/weak, 1=moderate, 2=confirmed+strong
		maxSevRank := 0
		maxSevLabel := "none"
		for _, f := range dedupFindings {
			if f.EPSSScore > maxEPSS {
				maxEPSS = f.EPSSScore
			}
			grade := db.ComputeProofGrade(f)
			confirmed := strings.EqualFold(f.VerificationState, "confirmed")
			switch {
			case confirmed && grade == db.ProofGradeStrong:
				bestProof = 2
			case (grade == db.ProofGradeModerate || confirmed) && bestProof < 1:
				bestProof = 1
			}
			if r := db.SeverityRank(f.Severity); r > maxSevRank {
				maxSevRank = r
				maxSevLabel = strings.ToLower(strings.TrimSpace(f.Severity))
			}
		}
		if len(dedupFindings) > 0 {
			likelihood = 2.0
		}
		if maxEPSS > 0 {
			epss := maxEPSS
			if epss > 1 {
				epss = 1
			}
			likelihood += math.Min(epss*5.0, 5.0)
			lDrivers = append(lDrivers, fmt.Sprintf("EPSS %.1f%%", epss*100))
		} else if len(dedupFindings) > 0 {
			likelihood += 1.0
			lDrivers = append(lDrivers, "baseline likelihood (no EPSS feed)")
		}
		if hasKEV {
			likelihood += 2.5
			lDrivers = append(lDrivers, "CISA KEV actively exploited")
		}
		if g.LayerCounts[LayerDNS] > 0 || g.LayerCounts[LayerFirewall] > 0 {
			likelihood += 1.5
			lDrivers = append(lDrivers, "public DNS/edge layer exposed")
		}
		switch bestProof {
		case 2:
			likelihood += 1.5
			lDrivers = append(lDrivers, "confirmed strong proof")
		case 1:
			likelihood += 0.8
			lDrivers = append(lDrivers, "moderate/confirmed proof")
		default:
			if len(dedupFindings) > 0 {
				lDrivers = append(lDrivers, "unverified/weak proof")
			}
		}
		likelihood = math.Round(clampFloat(likelihood, 0.5, 10.0)*10) / 10

		// Deterministic Impact (0.0–10.0)
		impactScore := 1.0
		var iDrivers []string
		switch maxSevRank {
		case 4:
			impactScore = 5.5
		case 3:
			impactScore = 4.2
		case 2:
			impactScore = 2.8
		case 1:
			impactScore = 1.5
		}
		if maxSevRank > 0 {
			iDrivers = append(iDrivers, fmt.Sprintf("max severity: %s", maxSevLabel))
		}
		hasLayer := func(name string) bool {
			for _, l := range chain {
				if l == name {
					return true
				}
			}
			return false
		}
		switch {
		case hasLayer(LayerDB):
			impactScore += 2.5
			iDrivers = append(iDrivers, "reaches db layer")
		case hasLayer(LayerFiles):
			impactScore += 1.8
			iDrivers = append(iDrivers, "reaches files layer")
		case hasLayer(LayerProcess):
			impactScore += 1.4
			iDrivers = append(iDrivers, "reaches process layer")
		case hasLayer(LayerFirewall):
			impactScore += 0.9
			iDrivers = append(iDrivers, "reaches firewall layer")
		default:
			impactScore += 0.6
			iDrivers = append(iDrivers, "reaches dns layer")
		}
		blast := math.Min(float64(len(chain))*0.4, 2.0)
		if g.AssetCount >= 5 {
			blast += 0.5
		}
		impactScore += blast
		iDrivers = append(iDrivers, fmt.Sprintf("%d asset(s) across %d layers", g.AssetCount, len(chain)))
		impactScore = math.Round(clampFloat(impactScore, 0.5, 10.0)*10) / 10

		score := int(math.Round(likelihood * impactScore))
		if score > 100 {
			score = 100
		}
		choke := chain[0]
		if len(chain) > 1 && g.LayerCounts[LayerFirewall] > 0 {
			choke = LayerFirewall
		}
		if kevByLayer[LayerProcess] {
			choke = LayerProcess
		}
		for _, l := range chain {
			impact[l]++
			riskReduced[l] += score
		}
		narrative := fmt.Sprintf("Theoretical read-only path across %s (L=%.1f x I=%.1f = %d/100; %d finding(s)); break at %s.",
			strings.Join(chain, " → "), likelihood, impactScore, score, len(fids), choke)
		paths = append(paths, ExposurePath{
			GroupKey:          g.Key,
			Layers:            chain,
			LikelihoodScore:   likelihood,
			ImpactScore:       impactScore,
			RiskScore:         score,
			HasKEV:            hasKEV,
			LikelihoodDrivers: lDrivers,
			ImpactDrivers:     iDrivers,
			ChainNarrative:    guard.RedactSecrets(narrative),
			FindingIDs:        fids,
			ChokePoint:        choke,
			Remediation:       guard.RedactSecrets(LayerCatalog[choke].DefaultRec),
		})
	}
	sort.Slice(paths, func(i, j int) bool {
		if paths[i].RiskScore != paths[j].RiskScore {
			return paths[i].RiskScore > paths[j].RiskScore
		}
		if paths[i].HasKEV != paths[j].HasKEV {
			return paths[i].HasKEV
		}
		return paths[i].GroupKey < paths[j].GroupKey
	})
	var fixes []ChokePointFix
	for l, cnt := range impact {
		prio := "medium"
		if cnt >= 2 || kevByLayer[l] || sevByLayer[l] >= 40 || riskReduced[l] >= 120 {
			prio = "high"
		}
		fixes = append(fixes, ChokePointFix{
			Layer:       l,
			PathsImpact: cnt,
			RiskReduced: riskReduced[l],
			Priority:    prio,
			Action:      guard.RedactSecrets(LayerCatalog[l].DefaultRec),
		})
	}
	sort.Slice(fixes, func(i, j int) bool {
		if fixes[i].RiskReduced != fixes[j].RiskReduced {
			return fixes[i].RiskReduced > fixes[j].RiskReduced
		}
		if fixes[i].PathsImpact != fixes[j].PathsImpact {
			return fixes[i].PathsImpact > fixes[j].PathsImpact
		}
		return fixes[i].Layer < fixes[j].Layer
	})
	return paths, fixes
}

func clampFloat(v, minV, maxV float64) float64 {
	if v < minV {
		return minV
	}
	if v > maxV {
		return maxV
	}
	return v
}

// EnsureRedactedControl verifies no accidentally unmasked token remains in notes.
func EnsureRedactedControl(s string) string {
	return strings.TrimSpace(guard.RedactSecrets(s))
}
