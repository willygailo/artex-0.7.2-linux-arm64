package server

import (
	"encoding/json"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// SwarmRoleSnapshot summarizes live execution state for one worker role inside a task.
type SwarmRoleSnapshot struct {
	Key           string   `json:"key"`
	Name          string   `json:"name"`
	Description   string   `json:"description,omitempty"`
	MaxConcurrent int      `json:"max_concurrent"` // 0 = bounded only by task worker pool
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
		case "service_worker", "nuclei_worker", "webapp_worker", "secrets_worker", "verifier_worker",
			"cms_worker", "sast_worker", "browser_worker", "cloud_worker", "osint_scope_worker":
			return 1
		}
	case "thorough":
		switch role {
		case "recon_worker":
			return 5
		case "service_worker", "nuclei_worker", "verifier_worker", "cms_worker", "browser_worker", "osint_scope_worker":
			return 2
		case "webapp_worker", "secrets_worker", "sast_worker", "cloud_worker":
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

func (e *Engine) tryAcquireRoleSlot(taskID, role, workerName string) bool {
	if role == "" {
		role = "worker"
	}
	capLimit := roleMaxConcurrentForProfile(role, e.taskProfile(taskID))
	e.roleMu.Lock()
	defer e.roleMu.Unlock()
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

// SwarmSnapshot computes live per-role worker counts and intent queue statistics for t.
func (e *Engine) SwarmSnapshot(t *Task) SwarmTaskSnapshot {
	roles := agent.SwarmRoles()
	snaps := make([]SwarmRoleSnapshot, 0, len(roles)+1)
	idx := make(map[string]int, len(roles)+1)
	profile := e.taskProfile(t.ID)
	for _, r := range roles {
		idx[r.Key] = len(snaps)
		snaps = append(snaps, SwarmRoleSnapshot{
			Key:           r.Key,
			Name:          r.Name,
			Description:   r.Description,
			MaxConcurrent: roleMaxConcurrentForProfile(r.Key, profile),
			Workers:       []string{},
		})
	}
	idx["worker"] = len(snaps)
	snaps = append(snaps, SwarmRoleSnapshot{
		Key:           "worker",
		Name:          "General Worker",
		Description:   "Fallback worker pool for untagged intents.",
		MaxConcurrent: 0,
		Workers:       []string{},
	})

	// Overlay live active slots from the engine.
	e.roleMu.Lock()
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

	// Overlay intent queue/completion counts from the task's exploration graph.
	if t.Store != nil {
		if nodes, err := t.Store.Nodes(2000); err == nil {
			for _, n := range nodes {
				if n.Kind != db.KindIntent {
					continue
				}
				role := agent.IntentRole(n)
				i, ok := idx[role]
				if !ok {
					i = idx["worker"]
				}
				switch n.State {
				case "open":
					snaps[i].Queued++
				case "done":
					snaps[i].Done++
				case "blocked", "exhausted":
					snaps[i].Failed++
				}
			}
		}
	}

	return SwarmTaskSnapshot{
		TaskID:       t.ID,
		TotalWorkers: e.m.Workers(),
		Roles:        snaps,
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
