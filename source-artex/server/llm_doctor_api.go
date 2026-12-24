package server

import (
	"net/http"

	"github.com/Autumn-27/artex/agent"
)

// POST /api/llm/doctor checks connectivity, latency, and real tool-call JSON
// compliance so operators can verify local Ollama/llama.cpp/vLLM models safely.
func (s *Server) llmDoctorHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Provider         string `json:"provider"`
		Model            string `json:"model"`
		BaseURL          string `json:"base_url"`
		Proxy            string `json:"proxy"`
		APIKey           string `json:"api_key"`
		ContextWindowK   int    `json:"context_window_k"`
		ThinkingType     string `json:"thinking_type"`
		ReasoningEffort  string `json:"reasoning_effort"`
		ProfileID        *int64 `json:"profile_id"`
		Streaming        *bool  `json:"streaming"`
		SessionHeaderKey string `json:"session_header_key"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	cfg := agent.ConfigFrom(req.Provider, req.Model, req.BaseURL, req.APIKey, req.Proxy)
	cfg.ContextWindowK = req.ContextWindowK
	cfg.ThinkingType = req.ThinkingType
	cfg.ReasoningEffort = req.ReasoningEffort
	cfg.SessionHeaderKey = req.SessionHeaderKey
	if req.Streaming != nil {
		cfg.Stream = *req.Streaming
	}
	if req.ProfileID != nil && (cfg.APIKey == "" || cfg.SessionHeaderKey == "") {
		if p, err := s.m.pg.ProfileByID(*req.ProfileID); err == nil && p != nil {
			if cfg.APIKey == "" {
				cfg.APIKey = p.APIKey
			}
			if cfg.SessionHeaderKey == "" {
				cfg.SessionHeaderKey = p.SessionHeaderKey
			}
		}
	}
	if cfg.APIKey == "" && !agent.IsLocalEndpoint(cfg.BaseURL) {
		s.cfgMu.Lock()
		cfg.APIKey = s.llmCfg.APIKey
		s.cfgMu.Unlock()
	}
	rep := agent.RunLLMDoctor(r.Context(), cfg)
	writeJSON(w, http.StatusOK, rep)
}
