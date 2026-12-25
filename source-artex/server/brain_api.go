package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/brain"
)

func (s *Server) registerDefensiveBrainRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/brain/kb/search", s.brainKBSearch)
	mux.HandleFunc("POST /api/brain/kb", s.brainKBUpsert)
	mux.HandleFunc("POST /api/brain/kb/sync", s.requireRole(s.brainKBSync, "admin", "operator"))
	mux.HandleFunc("POST /api/brain/correlate", s.brainCorrelate)
	mux.HandleFunc("GET /api/brain/proposals", s.brainListProposals)
	mux.HandleFunc("POST /api/brain/proposals", s.brainCreateProposal)
	mux.HandleFunc("PATCH /api/brain/proposals/{id}", s.brainReviewProposal)
	mux.HandleFunc("GET /api/tasks/{id}/hypotheses", s.taskHypothesesList)
	mux.HandleFunc("POST /api/tasks/{id}/hypotheses", s.taskHypothesesCreate)
	mux.HandleFunc("PATCH /api/tasks/{id}/hypotheses/{hid}", s.taskHypothesesUpdate)
}

func (s *Server) brainKBSearch(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	limit := atoiDefault(r.URL.Query().Get("limit"), 20)
	docs, err := brain.NewStore(pg).SearchKBDocuments(r.Context(), q, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if docs == nil {
		docs = []brain.KBDocument{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"documents": docs})
}

func (s *Server) brainKBUpsert(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var doc brain.KBDocument
	if err := decode(r, &doc); err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid JSON payload")
		return
	}
	saved, err := brain.NewStore(pg).UpsertKBDocument(r.Context(), doc)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"document": saved})
}

func resolveKnowledgeDir(baseDir string) string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_KNOWLEDGE_DIR")); v != "" {
		return v
	}
	candidates := []string{
		"/opt/knowledge/knowledge",
		filepath.Join(baseDir, "Memory-Research-Autumn", "knowledge"),
		filepath.Join(baseDir, "..", "Memory-Research-Autumn", "knowledge"),
	}
	for _, c := range candidates {
		if info, err := os.Stat(filepath.Join(c, "manifest.json")); err == nil && !info.IsDir() {
			return c
		}
	}
	return "/opt/knowledge/knowledge"
}

func kbAutoSeedEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_KB_AUTOSEED"))) {
	case "0", "false", "off", "no":
		return false
	default:
		return true
	}
}

// POST /api/brain/kb/sync seeds curated knowledge packs listed in manifest.json.
func (s *Server) brainKBSync(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	dir := resolveKnowledgeDir(".")
	stats, err := brain.SeedFromDir(r.Context(), brain.NewStore(pg), dir)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "knowledge sync failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"dir": dir, "stats": stats})
}

func (s *Server) brainCorrelate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Asset    brain.AssetCandidate `json:"asset"`
		Advisory brain.AdvisoryInput  `json:"advisory"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid JSON payload")
		return
	}
	res := brain.CorrelateAssetAdvisory(req.Asset, req.Advisory)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) brainListProposals(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	limit := atoiDefault(r.URL.Query().Get("limit"), 50)
	items, err := brain.NewStore(pg).ListProposals(r.Context(), status, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if items == nil {
		items = []brain.Proposal{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"proposals": items})
}

func (s *Server) brainCreateProposal(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Kind       string          `json:"kind"`
		Rationale  string          `json:"rationale"`
		Payload    json.RawMessage `json:"payload"`
		ProposedBy string          `json:"proposed_by"`
	}
	if err := decode(r, &req); err != nil || strings.TrimSpace(req.Kind) == "" || strings.TrimSpace(req.Rationale) == "" {
		writeErr(w, http.StatusBadRequest, "kind and rationale are required")
		return
	}
	saved, err := brain.NewStore(pg).CreateProposal(r.Context(), brain.Proposal{
		Kind:       strings.TrimSpace(req.Kind),
		Rationale:  strings.TrimSpace(req.Rationale),
		Payload:    req.Payload,
		ProposedBy: strings.TrimSpace(req.ProposedBy),
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"proposal": saved})
}

func (s *Server) brainReviewProposal(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "Invalid proposal ID")
		return
	}
	var req struct {
		Status   string `json:"status"`
		Reviewer string `json:"reviewer"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid JSON payload")
		return
	}
	reviewer := strings.TrimSpace(req.Reviewer)
	if reviewer == "" {
		reviewer = "ARTEX"
	}
	updated, err := brain.NewStore(pg).ReviewProposal(r.Context(), id, strings.TrimSpace(req.Status), reviewer)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"proposal": updated})
}

func (s *Server) taskHypothesesList(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	limit := atoiDefault(r.URL.Query().Get("limit"), 50)
	items, err := brain.NewStore(pg).ListHypotheses(r.Context(), taskID, status, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if items == nil {
		items = []brain.Hypothesis{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"hypotheses": items})
}

func (s *Server) taskHypothesesCreate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	var req struct {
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
		CreatedBy      string   `json:"created_by"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid JSON payload")
		return
	}
	layer, ok := brain.NormalizeSurfaceLayer(req.SurfaceLayer)
	if !ok {
		writeErr(w, http.StatusBadRequest, "surface_layer must be dns, firewall, db, process, or files")
		return
	}
	score := brain.ScoreHypothesisPriority(layer, req.Exposure, req.Criticality, req.IsKEV, req.EPSSScore, req.Confidence, req.PolicySeverity)
	createdBy := strings.TrimSpace(req.CreatedBy)
	if createdBy == "" {
		createdBy = "operator"
	}
	saved, err := brain.NewStore(pg).CreateHypothesis(r.Context(), brain.Hypothesis{
		TaskID:        taskID,
		Title:         req.Title,
		SurfaceLayer:  layer,
		WeakspotClass: req.WeakspotClass,
		Rationale:     req.Rationale,
		PriorityScore: score,
		Confidence:    req.Confidence,
		Status:        "brainstormed",
		AssetIDs:      req.AssetIDs,
		EvidenceIDs:   req.EvidenceIDs,
		KBRefs:        req.KBRefs,
		CreatedBy:     createdBy,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"hypothesis": saved})
}

func (s *Server) taskHypothesesUpdate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	hid, err := strconv.ParseInt(r.PathValue("hid"), 10, 64)
	if err != nil || hid <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid hypothesis id")
		return
	}
	var req struct {
		Status     string `json:"status"`
		Confidence string `json:"confidence"`
		IntentID   *int64 `json:"intent_id"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid JSON payload")
		return
	}
	updated, err := brain.NewStore(pg).UpdateHypothesisStatus(r.Context(), taskID, hid, req.Status, req.Confidence, req.IntentID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"hypothesis": updated})
}
