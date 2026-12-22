package server

import "net/http"

// taskSwarm returns live per-role Swarm worker activity and intent counts for a task.
func (s *Server) taskSwarm(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	writeJSON(w, http.StatusOK, s.engine.SwarmSnapshot(t))
}
