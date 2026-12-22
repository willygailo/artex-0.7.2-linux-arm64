package server

import (
	"encoding/json"
	"net/http"
)

// taskSwarm returns live per-role Swarm worker activity, wave progress, and queue counts for a task.
func (s *Server) taskSwarm(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	writeJSON(w, http.StatusOK, s.engine.SwarmSnapshot(t))
}

// taskSwarmRoleControl pauses/resumes a Swarm specialist role or overrides its live concurrency cap.
func (s *Server) taskSwarmRoleControl(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	role := r.PathValue("role")
	var req struct {
		Paused        *bool `json:"paused"`
		MaxConcurrent *int  `json:"max_concurrent"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	paused, capLimit := s.engine.SetRoleControl(t.ID, role, req.Paused, req.MaxConcurrent)
	writeJSON(w, http.StatusOK, map[string]any{
		"task_id":        t.ID,
		"role":           role,
		"paused":         paused,
		"max_concurrent": capLimit,
	})
}
