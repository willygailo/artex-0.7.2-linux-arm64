package server

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/surface"
)

// SwarmWaveSnapshot summarizes execution progress for one methodology wave (0–6).
type SwarmWaveSnapshot struct {
	Wave           int    `json:"wave"`
	Queued         int    `json:"queued"`
	Active         int    `json:"active"`
	Done           int    `json:"done"`
	Failed         int    `json:"failed"`
	WaveGateReady  bool   `json:"gate_ready"`
	WaveGateReason string `json:"gate_reason,omitempty"`
}

// SwarmRoleSnapshot summarizes live execution state for one worker role inside a task.
type SwarmRoleSnapshot struct {
	Key           string   `json:"key"`
	Name          string   `json:"name"`
	Description   string   `json:"description,omitempty"`
	Skills        []string `json:"skills,omitempty"`
	MaxConcurrent int      `json:"max_concurrent"` // 0 = bounded only by task worker pool
	Paused        bool     `json:"paused"`
	Active        int      `json:"active"`
	Queued        int      `json:"queued"`
	Done          int      `json:"done"`
	Failed        int      `json:"failed"`
	Workers       []string `json:"workers"`
}

// SwarmTaskSnapshot is returned by GET /api/tasks/{id}/swarm.
type SwarmTaskSnapshot struct {
	TaskID          string              `json:"task_id"`
	TotalWorkers    int                 `json:"total_workers"`
	StrictWaveGates bool                `json:"strict_wave_gates,omitempty"`
	Roles           []SwarmRoleSnapshot `json:"roles"`
	Waves           []SwarmWaveSnapshot `json:"waves"`
}

type roleWorkerMap struct {
	count   int
	workers map[string]int // worker name -> active count
}

func roleMaxConcurrentForProfile(role, profile string) int {
	switch profile {
	case "conservative":
		switch role {
		case "recon_worker":
			return 2
		case "worker":
			return 0
		default:
			if _, ok := agent.LookupSwarmRole(role); ok {
				return 1
			}
		}
	case "thorough":
		switch role {
		case "recon_worker":
			return 5
		case "service_worker", "nuclei_worker", "verifier_worker", "cms_worker",
			"browser_worker", "osint_scope_worker", "iac_k8s_worker", "purple_team_worker",
			"remediation_worker":
			return 2
		case "webapp_worker", "secrets_worker", "sast_worker", "cloud_worker",
			"auth_sso_worker", "realtime_api_worker", "cve_intel_worker":
			return 3
		}
	}
	if sr, ok := agent.LookupSwarmRole(role); ok && sr.MaxConcurrent > 0 {
		return sr.MaxConcurrent
	}
	return 0 // generic "worker": bounded only by the task's total worker pool
}

func roleMaxConcurrent(role string) int {
	return roleMaxConcurrentForProfile(role, "standard")
}

func (e *Engine) taskProfile(taskID string) string {
	if e.m == nil || e.m.assets == nil {
		return "standard"
	}
	var id int64
	if err := json.Unmarshal([]byte(taskID), &id); err != nil || id <= 0 {
		return "standard"
	}
	roe, err := e.m.assets.GetTaskRoE(id)
	if err != nil || roe == nil || roe.Profile == "" {
		return "standard"
	}
	return roe.Profile
}

// SetRoleControl pauses/resumes a specific Swarm role or overrides its live concurrency cap for a task.
func (e *Engine) SetRoleControl(taskID, role string, paused *bool, maxConcurrent *int) (bool, int) {
	normRole, ok := agent.NormalizeSwarmRole(role)
	if !ok || normRole == "" {
		normRole = "worker"
	}
	profile := e.taskProfile(taskID)
	e.roleMu.Lock()
	defer e.roleMu.Unlock()
	if paused != nil {
		if e.rolePaused == nil {
			e.rolePaused = make(map[string]map[string]bool)
		}
		if e.rolePaused[taskID] == nil {
			e.rolePaused[taskID] = make(map[string]bool)
		}
		e.rolePaused[taskID][normRole] = *paused
	}
	if maxConcurrent != nil {
		if e.roleCapOverride == nil {
			e.roleCapOverride = make(map[string]map[string]int)
		}
		if e.roleCapOverride[taskID] == nil {
			e.roleCapOverride[taskID] = make(map[string]int)
		}
		capVal := *maxConcurrent
		if capVal <= 0 {
			delete(e.roleCapOverride[taskID], normRole)
		} else {
			if capVal > 16 {
				capVal = 16
			}
			e.roleCapOverride[taskID][normRole] = capVal
		}
	}
	isPaused := e.rolePaused[taskID][normRole]
	effectiveCap := roleMaxConcurrentForProfile(normRole, profile)
	if ov, exists := e.roleCapOverride[taskID][normRole]; exists && ov > 0 {
		effectiveCap = ov
	}
	return isPaused, effectiveCap
}

func (e *Engine) tryAcquireRoleSlot(taskID, role, workerName string) bool {
	if role == "" {
		role = "worker"
	}
	profile := e.taskProfile(taskID)
	e.roleMu.Lock()
	defer e.roleMu.Unlock()
	if e.rolePaused != nil && e.rolePaused[taskID] != nil && e.rolePaused[taskID][role] {
		return false
	}
	capLimit := roleMaxConcurrentForProfile(role, profile)
	if e.roleCapOverride != nil && e.roleCapOverride[taskID] != nil {
		if ov, exists := e.roleCapOverride[taskID][role]; exists && ov > 0 {
			capLimit = ov
		}
	}
	if e.roleActive == nil {
		e.roleActive = make(map[string]map[string]*roleWorkerMap)
	}
	byRole := e.roleActive[taskID]
	if byRole == nil {
		byRole = make(map[string]*roleWorkerMap)
		e.roleActive[taskID] = byRole
	}
	slot := byRole[role]
	if capLimit > 0 && slot != nil && slot.count >= capLimit {
		return false
	}
	if slot == nil {
		slot = &roleWorkerMap{workers: make(map[string]int)}
		byRole[role] = slot
	}
	slot.count++
	slot.workers[workerName]++
	return true
}

func (e *Engine) releaseRoleSlot(taskID, role, workerName string) {
	if role == "" {
		role = "worker"
	}
	e.roleMu.Lock()
	defer e.roleMu.Unlock()
	byRole := e.roleActive[taskID]
	if byRole == nil {
		return
	}
	slot := byRole[role]
	if slot == nil {
		return
	}
	if slot.count > 0 {
		slot.count--
	}
	if slot.workers[workerName] <= 1 {
		delete(slot.workers, workerName)
	} else {
		slot.workers[workerName]--
	}
	if slot.count == 0 {
		delete(byRole, role)
	}
	if len(byRole) == 0 {
		delete(e.roleActive, taskID)
	}
}

// intentDependenciesMet checks optional payload.depends_on prerequisite intent IDs.
// An intent can only be claimed once all declared prerequisites reach a terminal state.
func intentDependenciesMet(t *Task, intent *db.Node) bool {
	if t == nil || t.Store == nil || intent == nil || len(intent.Payload) == 0 {
		return true
	}
	var p struct {
		DependsOn []json.RawMessage `json:"depends_on"`
	}
	if err := json.Unmarshal(intent.Payload, &p); err != nil || len(p.DependsOn) == 0 {
		return true
	}
	for _, raw := range p.DependsOn {
		s := strings.Trim(strings.TrimSpace(string(raw)), `"`)
		depID, err := strconv.ParseInt(s, 10, 64)
		if err != nil || depID <= 0 {
			continue
		}
		dep, err := t.Store.GetNode(depID)
		if err != nil || dep == nil {
			continue
		}
		switch dep.State {
		case "done", "blocked", "exhausted", "stopped", "deleted":
			// terminal
		default:
			return false
		}
	}
	return true
}

// SetStrictWaveGates toggles opt-in sequential wave-gate enforcement for a task.
func (e *Engine) SetStrictWaveGates(taskID string, strict bool) {
	if strict {
		e.strictWaveGates.Store(taskID, true)
	} else {
		e.strictWaveGates.Delete(taskID)
	}
}

func (e *Engine) isStrictWaveGates(taskID string) bool {
	v, ok := e.strictWaveGates.Load(taskID)
	return ok && v.(bool)
}

func intentWaveNumber(intent *db.Node) int {
	if intent == nil || len(intent.Payload) == 0 {
		return 0
	}
	var p struct {
		Wave int `json:"wave"`
	}
	if err := json.Unmarshal(intent.Payload, &p); err != nil {
		return 0
	}
	if p.Wave < 0 {
		return 0
	}
	if p.Wave > 6 {
		return 6
	}
	return p.Wave
}

// waveGateAllowsClaim blocks claiming Wave N intents while Wave 0..N-1 still has
// open or running intents when opt-in strict_wave_gates is enabled for the task.
func (e *Engine) waveGateAllowsClaim(t *Task, intent *db.Node) bool {
	if t == nil || t.Store == nil || !e.isStrictWaveGates(t.ID) {
		return true
	}
	w := intentWaveNumber(intent)
	if w <= 0 {
		return true
	}
	rows, err := t.Store.SwarmQueueStats()
	if err != nil {
		return true
	}
	for _, r := range rows {
		if r.Wave >= 0 && r.Wave < w && (r.State == "open" || r.State == "running") && r.Count > 0 {
			return false
		}
	}
	return true
}

// intentRiskGateAllowed enforces optional payload.risk_gate controls:
//   - destructive_blocked: always denied
//   - requires_approval: paused until payload.approval_granted is true
//   - read_only / empty: allowed immediately
func (e *Engine) intentRiskGateAllowed(t *Task, intent *db.Node) (bool, string) {
	if intent == nil || len(intent.Payload) == 0 {
		return true, ""
	}
	var p struct {
		RiskGate        string `json:"risk_gate"`
		ApprovalGranted bool   `json:"approval_granted"`
	}
	if err := json.Unmarshal(intent.Payload, &p); err != nil {
		return true, ""
	}
	switch strings.ToLower(strings.TrimSpace(p.RiskGate)) {
	case "destructive_blocked":
		return false, "destructive_blocked"
	case "requires_approval":
		if !p.ApprovalGranted {
			return false, "requires_approval"
		}
	}
	return true, ""
}

func (e *Engine) handleBlockedRiskGate(t *Task, intent *db.Node, gateReason string) {
	if t == nil || t.Store == nil || intent == nil {
		return
	}
	if gateReason == "destructive_blocked" {
		_ = t.Store.SetNodeState(intent.ID, "blocked")
		e.emitActivity(t, db.Activity{
			Worker:  "engine",
			Kind:    "note",
			Summary: fmt.Sprintf("Blocked intent #%d: risk_gate=destructive_blocked is prohibited in authorized assessments.", intent.ID),
		})
		return
	}
	if gateReason == "requires_approval" {
		key := t.ID + ":" + strconv.FormatInt(intent.ID, 10)
		if _, loaded := e.riskGateNoted.LoadOrStore(key, true); !loaded {
			e.emitActivity(t, db.Activity{
				Worker:  "engine",
				Kind:    "note",
				Summary: fmt.Sprintf("Paused intent #%d awaiting operator approval (risk_gate=requires_approval; set approval_granted=true to proceed).", intent.ID),
			})
		}
	}
}

func autoChainSeverities() map[string]bool {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_AUTO_CHAIN_SEVERITIES")))
	if raw == "off" || raw == "none" || raw == "0" {
		return nil
	}
	if raw == "" {
		raw = "critical,high"
	}
	out := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		s := strings.TrimSpace(part)
		if s != "" {
			out[s] = true
		}
	}
	return out
}

func shouldAutoChainFinding(f *db.DBFinding, sevs map[string]bool) bool {
	if f == nil || len(sevs) == 0 {
		return false
	}
	if !strings.EqualFold(f.VerificationState, "confirmed") {
		return false
	}
	if f.IsKEV {
		return true
	}
	return sevs[strings.ToLower(strings.TrimSpace(f.Severity))]
}

// maybeEnqueuePostVerifyChain automatically chains confirmed findings matching
// ARTEX_AUTO_CHAIN_SEVERITIES (default: critical,high + is_kev) into Wave 6
// defensive enrichment (optional cve_intel_worker -> purple_team_worker ->
// remediation_worker, keeping DisableBash=true on Wave 6 roles).
func (e *Engine) maybeEnqueuePostVerifyChain(t *Task, sourceIntentID int64, sourceRole string) {
	if t == nil || t.Store == nil || e.m == nil || e.m.pg == nil {
		return
	}
	if sourceRole != "verifier_worker" {
		return
	}
	sevs := autoChainSeverities()
	if len(sevs) == 0 {
		return
	}
	taskNum, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskNum <= 0 {
		return
	}
	findings, err := e.m.pg.ListFindingsForExport(db.FindingFilter{TaskID: t.ID}, nil)
	if err != nil || len(findings) == 0 {
		return
	}
	for _, f := range findings {
		if !shouldAutoChainFinding(f, sevs) {
			continue
		}
		key := t.ID + ":" + strconv.FormatInt(f.ID, 10)
		if _, loaded := e.postVerifySent.LoadOrStore(key, true); loaded {
			continue
		}
		var prevID int64 = sourceIntentID
		needsCVE := len(f.CVEIDs) > 0 || f.Ecosystem != "" || strings.Contains(strings.ToLower(f.VulnClass), "cve")
		if needsCVE {
			cvePayload := map[string]any{
				"summary":   fmt.Sprintf("[Auto-Chain][W4] Enrich confirmed %s finding #%d (%s) with NVD/KEV/EPSS/OSV intelligence (read-only).", strings.ToUpper(f.Severity), f.ID, guard.RedactSecrets(f.VulnClass)),
				"role":      "cve_intel_worker",
				"wave":      4,
				"risk_gate": "read_only",
				"rationale": "Confirmed finding has CVE/ecosystem metadata requiring authoritative advisory enrichment before Wave 6 prioritization.",
				"fallback":  "Use offline CISA KEV snapshot or local tech-cpe-map.json if online advisory feeds are unreachable.",
			}
			if prevID > 0 {
				cvePayload["depends_on"] = []int64{prevID}
			}
			if len(f.AssetIDs) > 0 {
				cvePayload["asset_ids"] = f.AssetIDs
			}
			if cid, cerr := t.Store.AddIntent(cvePayload, 8, f.AssetIDs, "engine"); cerr == nil {
				if f.NodeID != nil && *f.NodeID > 0 {
					_ = t.Store.Link(*f.NodeID, db.RelDerivedFrom, cid)
				}
				prevID = cid
			}
		}

		ptPayload := map[string]any{
			"summary":   fmt.Sprintf("[Auto-Chain][W6] Map confirmed %s finding #%d (%s) to CWE/OWASP/ATT&CK/detection notes (no target probing).", strings.ToUpper(f.Severity), f.ID, guard.RedactSecrets(f.VulnClass)),
			"role":      "purple_team_worker",
			"wave":      6,
			"risk_gate": "read_only",
			"rationale": "Translate verified proof into defensive detection telemetry and taxonomy mapping.",
			"fallback":  "If advisory details are partial, map directly to OWASP WSTG/CWE and log-based detection guidance.",
		}
		if prevID > 0 {
			ptPayload["depends_on"] = []int64{prevID}
		}
		if len(f.AssetIDs) > 0 {
			ptPayload["asset_ids"] = f.AssetIDs
		}
		ptID, perr := t.Store.AddIntent(ptPayload, 7, f.AssetIDs, "engine")
		if perr != nil {
			e.postVerifySent.Delete(key)
			continue
		}
		if f.NodeID != nil && *f.NodeID > 0 {
			_ = t.Store.Link(*f.NodeID, db.RelDerivedFrom, ptID)
		}

		remPayload := map[string]any{
			"summary":    fmt.Sprintf("[Auto-Chain][W6] Prepare remediation plan, compensating controls, and safe retest command for confirmed finding #%d.", f.ID),
			"role":       "remediation_worker",
			"wave":       6,
			"risk_gate":  "read_only",
			"depends_on": []int64{ptID},
			"rationale":  "Close the verification loop with patch targets, hardening snippets, and regression verification steps.",
			"fallback":   "If no upstream patch exists, document compensating controls and residual risk tier (keeping KEV at P0).",
		}
		if len(f.AssetIDs) > 0 {
			remPayload["asset_ids"] = f.AssetIDs
		}
		if rid, rerr := t.Store.AddIntent(remPayload, 7, f.AssetIDs, "engine"); rerr == nil && f.NodeID != nil && *f.NodeID > 0 {
			_ = t.Store.Link(*f.NodeID, db.RelDerivedFrom, rid)
		}
		e.emitActivity(t, db.Activity{
			Worker:  "engine",
			Kind:    "note",
			Summary: fmt.Sprintf("Auto-chained Wave 6 enrichment for confirmed %s finding #%d (purple_team_worker #%d -> remediation_worker)", strings.ToUpper(f.Severity), f.ID, ptID),
		})
	}
}

// maybeEnqueueAutoVerifier automatically queues one verifier_worker intent per unverified
// critical/high finding so scanner candidates are independently verified before final reports.
func (e *Engine) maybeEnqueueAutoVerifier(t *Task, sourceIntentID int64, sourceRole string) {
	if t == nil || t.Store == nil || e.m == nil || e.m.pg == nil {
		return
	}
	if sourceRole == "verifier_worker" || sourceRole == "purple_team_worker" || sourceRole == "cve_intel_worker" || sourceRole == "remediation_worker" {
		return
	}
	taskNum, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskNum <= 0 {
		return
	}
	candidates, err := e.m.pg.ListUnverifiedHighFindings(taskNum)
	if err != nil || len(candidates) == 0 {
		return
	}
	for _, f := range candidates {
		key := t.ID + ":" + strconv.FormatInt(f.ID, 10)
		if _, loaded := e.autoVerifySent.LoadOrStore(key, true); loaded {
			continue
		}
		layer := surface.ClassifyFindingLayer(f)
		summary := fmt.Sprintf("[Auto-Verify][%s] Independently reproduce/refute %s finding #%d (%s) and report confirmed status with redacted evidence.",
			strings.ToUpper(layer), strings.ToUpper(f.Severity), f.ID, f.VulnClass)
		payload := map[string]any{
			"summary":                summary,
			"role":                   "verifier_worker",
			"wave":                   5,
			"surface_layer":          layer,
			"auto_verify_finding_id": f.ID,
		}
		if sourceIntentID > 0 {
			payload["depends_on"] = []int64{sourceIntentID}
		}
		if len(f.AssetIDs) > 0 {
			payload["asset_ids"] = f.AssetIDs
		}
		id, err := t.Store.AddIntent(payload, 9, f.AssetIDs, "engine")
		if err != nil {
			e.autoVerifySent.Delete(key)
			continue
		}
		if f.NodeID != nil && *f.NodeID > 0 {
			_ = t.Store.Link(*f.NodeID, db.RelDerivedFrom, id)
		}
		e.emitActivity(t, db.Activity{
			Worker:  "engine",
			Kind:    "note",
			Summary: fmt.Sprintf("Auto-dispatched verifier_worker intent #%d for %s finding #%d", id, strings.ToUpper(f.Severity), f.ID),
		})
	}
}

// SwarmSnapshot computes live per-role worker counts, wave progress, and SQL-aggregated queue statistics.
func (e *Engine) SwarmSnapshot(t *Task) SwarmTaskSnapshot {
	roles := agent.SwarmRoles()
	snaps := make([]SwarmRoleSnapshot, 0, len(roles)+1)
	idx := make(map[string]int, len(roles)+1)
	profile := e.taskProfile(t.ID)

	e.roleMu.Lock()
	pausedMap := e.rolePaused[t.ID]
	overrideMap := e.roleCapOverride[t.ID]
	for _, r := range roles {
		idx[r.Key] = len(snaps)
		capLimit := roleMaxConcurrentForProfile(r.Key, profile)
		if ov, ok := overrideMap[r.Key]; ok && ov > 0 {
			capLimit = ov
		}
		snaps = append(snaps, SwarmRoleSnapshot{
			Key:           r.Key,
			Name:          r.Name,
			Description:   r.Description,
			Skills:        append([]string(nil), r.Skills...),
			MaxConcurrent: capLimit,
			Paused:        pausedMap[r.Key],
			Workers:       []string{},
		})
	}
	idx["worker"] = len(snaps)
	workerCap := 0
	if ov, ok := overrideMap["worker"]; ok && ov > 0 {
		workerCap = ov
	}
	snaps = append(snaps, SwarmRoleSnapshot{
		Key:           "worker",
		Name:          "General Worker",
		Description:   "Fallback worker pool for untagged intents.",
		MaxConcurrent: workerCap,
		Paused:        pausedMap["worker"],
		Workers:       []string{},
	})

	// Overlay live active slots from the engine.
	byRole := e.roleActive[t.ID]
	for role, slot := range byRole {
		i, ok := idx[role]
		if !ok {
			i = idx["worker"]
		}
		snaps[i].Active += slot.count
		for wname := range slot.workers {
			snaps[i].Workers = append(snaps[i].Workers, wname)
		}
	}
	e.roleMu.Unlock()

	waves := make([]SwarmWaveSnapshot, 7)
	for w := 0; w <= 6; w++ {
		waves[w].Wave = w
	}

	// SQL aggregate avoids Nodes(2000) truncation on large enterprise tasks.
	if t.Store != nil {
		if rows, err := t.Store.SwarmQueueStats(); err == nil {
			for _, row := range rows {
				roleKey, ok := agent.NormalizeSwarmRole(row.Role)
				if !ok {
					roleKey = "worker"
				}
				i, exists := idx[roleKey]
				if !exists {
					i = idx["worker"]
				}
				w := row.Wave
				if w < 0 || w > 6 {
					w = 0
				}
				switch row.State {
				case "open":
					snaps[i].Queued += row.Count
					waves[w].Queued += row.Count
				case "running":
					waves[w].Active += row.Count
				case "done":
					snaps[i].Done += row.Count
					waves[w].Done += row.Count
				case "blocked", "exhausted":
					snaps[i].Failed += row.Count
					waves[w].Failed += row.Count
				}
			}
		}
	}

	// Compute advisory or strict wave-gate readiness without deadlocking manual intents.
	strict := e.isStrictWaveGates(t.ID)
	completedPrior := 0
	openPrior := 0
	for w := 0; w <= 6; w++ {
		if w == 0 {
			waves[w].WaveGateReady = true
			waves[w].WaveGateReason = "Preflight open"
		} else if strict && openPrior > 0 {
			waves[w].WaveGateReady = false
			waves[w].WaveGateReason = fmt.Sprintf("Strict gate waiting on %d open/running intent(s) in W0-W%d", openPrior, w-1)
		} else if completedPrior > 0 {
			waves[w].WaveGateReady = true
			waves[w].WaveGateReason = "Prior wave outputs ready"
		} else if waves[w].Active > 0 || waves[w].Done > 0 || waves[w].Queued > 0 {
			waves[w].WaveGateReady = true
			if w >= 2 {
				waves[w].WaveGateReason = fmt.Sprintf("Active override without completed prior wave (W0-W%d)", w-1)
			}
		} else {
			waves[w].WaveGateReady = false
			waves[w].WaveGateReason = fmt.Sprintf("Waiting for prior wave outputs (W0-W%d)", w-1)
		}
		completedPrior += waves[w].Done
		openPrior += waves[w].Queued + waves[w].Active
	}

	return SwarmTaskSnapshot{
		TaskID:          t.ID,
		TotalWorkers:    e.m.Workers(),
		StrictWaveGates: strict,
		Roles:           snaps,
		Waves:           waves,
	}
}

func intentRoleLabel(intent *db.Node) string {
	r := agent.IntentRole(intent)
	if r == "" {
		return "worker"
	}
	return r
}

func formatWorkerLabel(workerName, role string, intentID int64) string {
	if role != "" && role != "worker" {
		return workerName + " [" + role + "] · #" + itoa64(intentID)
	}
	return workerName + " · #" + itoa64(intentID)
}

func itoa64(v int64) string {
	b, _ := json.Marshal(v)
	return strings.TrimSpace(string(b))
}
