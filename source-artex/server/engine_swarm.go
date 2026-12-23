package server

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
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
	TaskID       string              `json:"task_id"`
	TotalWorkers int                 `json:"total_workers"`
	Roles        []SwarmRoleSnapshot `json:"roles"`
	Waves        []SwarmWaveSnapshot `json:"waves"`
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

	// Compute advisory wave-gate readiness without deadlocking manual intents.
	completedPrior := 0
	for w := 0; w <= 6; w++ {
		if w == 0 {
			waves[w].WaveGateReady = true
			waves[w].WaveGateReason = "Preflight open"
		} else if completedPrior > 0 || waves[w].Active > 0 || waves[w].Done > 0 || waves[w].Queued > 0 {
			waves[w].WaveGateReady = true
			if w >= 5 && completedPrior == 0 {
				waves[w].WaveGateReason = "Active without completed earlier wave"
			}
		} else {
			waves[w].WaveGateReady = false
			waves[w].WaveGateReason = fmt.Sprintf("Waiting for prior wave outputs (W0-W%d)", w-1)
		}
		completedPrior += waves[w].Done
	}

	return SwarmTaskSnapshot{
		TaskID:       t.ID,
		TotalWorkers: e.m.Workers(),
		Roles:        snaps,
		Waves:        waves,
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
