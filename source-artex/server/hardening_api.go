package server

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/hardening"
	"github.com/Autumn-27/artex/report"
)

func (s *Server) registerHardeningRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/hardening/policies", s.hardeningPolicies)
	mux.HandleFunc("GET /api/hardening/scorecard", s.hardeningScorecard)
	mux.HandleFunc("POST /api/hardening/snapshots", s.hardeningCaptureSnapshot)
	mux.HandleFunc("GET /api/hardening/drift", s.hardeningDrift)
}

func parseOptionalTaskID(r *http.Request) (*int64, bool) {
	raw := strings.TrimSpace(r.URL.Query().Get("task_id"))
	if raw == "" {
		return nil, true
	}
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return nil, false
	}
	return &id, true
}

func (s *Server) hardeningPolicies(w http.ResponseWriter, _ *http.Request) {
	packs, err := hardening.LoadPolicies(hardening.ResolvePoliciesDir())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"policies": packs})
}

func (s *Server) computeCurrentHardening(w http.ResponseWriter, taskID *int64) (hardening.Snapshot, bool) {
	pg := s.pg(w)
	if pg == nil {
		return hardening.Snapshot{}, false
	}
	var (
		fs  []*db.DBFinding
		err error
	)
	if taskID != nil && *taskID > 0 {
		fs, err = pg.ListFindingsForExport(db.FindingFilter{TaskID: strconv.FormatInt(*taskID, 10)}, nil)
	} else {
		fs, err = pg.ListFindings(500)
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return hardening.Snapshot{}, false
	}
	sc := report.BuildHardeningScorecard(fs)
	doms := make([]hardening.DomainStatus, 0, len(sc.Domains))
	for _, d := range sc.Domains {
		doms = append(doms, hardening.DomainStatus{
			Domain:        d.Domain,
			Status:        d.Status,
			FindingsCount: d.FindingsCount,
		})
	}
	return hardening.Snapshot{TaskID: taskID, Score: sc.Score, Domains: doms}, true
}

func (s *Server) hardeningScorecard(w http.ResponseWriter, r *http.Request) {
	taskID, ok := parseOptionalTaskID(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid task_id")
		return
	}
	snap, ok := s.computeCurrentHardening(w, taskID)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) hardeningCaptureSnapshot(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := parseOptionalTaskID(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid task_id")
		return
	}
	snap, ok := s.computeCurrentHardening(w, taskID)
	if !ok {
		return
	}
	saved, err := hardening.NewStore(pg).InsertSnapshot(r.Context(), snap)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"snapshot": saved})
}

func (s *Server) hardeningDrift(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := parseOptionalTaskID(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid task_id")
		return
	}
	snaps, err := hardening.NewStore(pg).ListSnapshots(r.Context(), taskID, 10)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(snaps) < 2 {
		writeJSON(w, http.StatusOK, map[string]any{"snapshots": snaps, "has_drift": false})
		return
	}
	delta := hardening.ComputeDrift(snaps[1], snaps[0])
	writeJSON(w, http.StatusOK, map[string]any{"snapshots": snaps, "has_drift": true, "drift": delta})
}
