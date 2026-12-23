package server

import (
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/brain"
	"github.com/Autumn-27/artex/eval"
)

func (s *Server) registerEvalRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/eval/feedback", s.evalListFeedback)
	mux.HandleFunc("POST /api/eval/feedback", s.evalCreateFeedback)
	mux.HandleFunc("GET /api/eval/runs", s.evalListRuns)
	mux.HandleFunc("POST /api/eval/runs", s.evalRecordRun)
	mux.HandleFunc("POST /api/eval/calibrate", s.evalProposeCalibration)
}

func (s *Server) evalListFeedback(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	items, err := eval.NewStore(pg).ListTriageFeedback(r.Context(), atoiDefault(r.URL.Query().Get("limit"), 50))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if items == nil {
		items = []eval.FeedbackEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"feedback": items})
}

func (s *Server) evalCreateFeedback(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var entry eval.FeedbackEntry
	if err := decode(r, &entry); err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid JSON payload")
		return
	}
	entry.Verdict = strings.ToLower(strings.TrimSpace(entry.Verdict))
	if entry.FindingID <= 0 || entry.Verdict == "" {
		writeErr(w, http.StatusBadRequest, "finding_id and verdict are required")
		return
	}
	if strings.TrimSpace(entry.Reviewer) == "" {
		entry.Reviewer = "ARTEX"
	}
	saved, err := eval.NewStore(pg).InsertTriageFeedback(r.Context(), entry)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"feedback": saved})
}

func (s *Server) evalListRuns(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	runs, err := eval.NewStore(pg).ListEvalRuns(r.Context(), atoiDefault(r.URL.Query().Get("limit"), 30))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if runs == nil {
		runs = []eval.RunScore{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": runs})
}

func (s *Server) evalRecordRun(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var run eval.RunScore
	if err := decode(r, &run); err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid JSON payload")
		return
	}
	if strings.TrimSpace(run.ModelProfile) == "" || strings.TrimSpace(run.PromptVersion) == "" {
		writeErr(w, http.StatusBadRequest, "model_profile and prompt_version are required")
		return
	}
	saved, err := eval.NewStore(pg).InsertEvalRun(r.Context(), run)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"run": saved})
}

// evalProposeCalibration inspects recent analyst feedback and, when warranted,
// stages a draft knowledge_proposals row requiring explicit human review.
func (s *Server) evalProposeCalibration(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	entries, err := eval.NewStore(pg).ListTriageFeedback(r.Context(), 200)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	draft := eval.BuildCalibrationDraft(entries, 5)
	if draft == nil {
		writeJSON(w, http.StatusOK, map[string]any{"proposed": false, "reason": "insufficient false-positive or adjustment signal"})
		return
	}
	prop, err := brain.NewStore(pg).CreateProposal(r.Context(), brain.Proposal{
		Kind:       draft.Kind,
		Rationale:  draft.Rationale,
		Payload:    draft.Payload,
		ProposedBy: "eval-calibrator",
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"proposed": true, "proposal": prop})
}
