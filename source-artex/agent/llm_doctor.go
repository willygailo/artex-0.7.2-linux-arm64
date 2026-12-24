package agent

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// LLMDoctorReport summarizes connectivity, latency, structured JSON validity,
// and real tool-call compliance for a cloud or local LLM endpoint.
type LLMDoctorReport struct {
	OK              bool     `json:"ok"`
	Reachable       bool     `json:"reachable"`
	LocalEndpoint   bool     `json:"local_endpoint"`
	Model           string   `json:"model"`
	Provider        string   `json:"provider"`
	LatencyMS       int64    `json:"latency_ms"`
	ToolCallOK      bool     `json:"tool_call_ok"`
	JSONValid       bool     `json:"json_valid"`
	RecommendedRole string   `json:"recommended_role"` // planner_and_worker | lightweight_worker_only | unavailable
	Reply           string   `json:"reply,omitempty"`
	Error           string   `json:"error,omitempty"`
	Warnings        []string `json:"warnings,omitempty"`
}

// RunLLMDoctor runs a fast non-destructive connectivity + single tool-call
// compliance probe with zero retries so local/small models surface quirks immediately.
func RunLLMDoctor(ctx context.Context, cfg Config) LLMDoctorReport {
	rep := LLMDoctorReport{
		LocalEndpoint:   IsLocalEndpoint(cfg.BaseURL),
		Model:           cfg.Model,
		Provider:        cfg.Provider(),
		RecommendedRole: "unavailable",
	}
	if cfg.EffectiveAPIKey() == "" {
		rep.Error = "API key required for non-local endpoints"
		return rep
	}
	if cfg.ContextWindowK > 0 && cfg.ContextWindowK < minWindowK {
		rep.Warnings = append(rep.Warnings, "context_window_k is below 32K; compaction will clamp to 32K floor")
	}
	// Disable retries for fast diagnostics.
	diagCfg := cfg
	diagCfg.Retry = RetryConfig{ConnectAttempts: -1, EmptyAttempts: -1, StreamAttempts: -1}

	lat, reply, err := TestConnection(ctx, diagCfg)
	rep.LatencyMS = lat.Milliseconds()
	if err != nil {
		rep.Error = err.Error()
		return rep
	}
	rep.Reachable = true
	if r := []rune(strings.TrimSpace(reply)); len(r) > 120 {
		rep.Reply = string(r[:120])
	} else {
		rep.Reply = strings.TrimSpace(reply)
	}

	// Verify real single tool-call compliance using a read-only no-op schema.
	prov, pErr := diagCfg.NewProvider()
	if pErr != nil {
		rep.Warnings = append(rep.Warnings, "tool-call probe skipped: "+pErr.Error())
		rep.OK = true
		rep.RecommendedRole = "lightweight_worker_only"
		return rep
	}
	toolCalled := false
	jsonOK := false
	probeTool := actool.Build(actool.Spec{
		Name:        "doctor_echo",
		Description: "Diagnostic echo tool. Must be called with nonce='artex-ok'.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"nonce": map[string]any{"type": "string", "description": "Diagnostic nonce value"},
			},
			"required":             []string{"nonce"},
			"additionalProperties": false,
		},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(_ context.Context, raw json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			toolCalled = true
			var in struct {
				Nonce string `json:"nonce"`
			}
			if json.Unmarshal(raw, &in) == nil && strings.TrimSpace(in.Nonce) != "" {
				jsonOK = true
				return actool.Text("verified:" + in.Nonce), nil
			}
			return actool.Errorf("invalid_args"), nil
		},
	})
	tCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	tCtx = transcript.WithSessionID(tCtx, "doctor-"+transcript.NewSessionID())
	_, tErr := agentcore.Run(tCtx, agentcore.Options{
		Provider:       prov,
		Tools:          []actool.CoreTool{probeTool},
		SystemPrompt:   []string{"Call the doctor_echo tool once with nonce set to 'artex-ok', then reply DONE."},
		PermissionMode: acperm.ModeBypass,
		MaxTurns:       2,
		MaxTokens:      512,
		NonStreaming:   !diagCfg.Stream,
	}, "Run doctor_echo now.")
	rep.ToolCallOK = toolCalled
	rep.JSONValid = jsonOK
	rep.OK = true
	switch {
	case toolCalled && jsonOK && tErr == nil:
		rep.RecommendedRole = "planner_and_worker"
	case toolCalled && !jsonOK:
		rep.RecommendedRole = "lightweight_worker_only"
		rep.Warnings = append(rep.Warnings, "model invoked tool with malformed/missing JSON arguments; prefer for simple workers or pick a stronger tool-calling model")
	default:
		rep.RecommendedRole = "lightweight_worker_only"
		msg := "model did not execute structured tool call probe; avoid assigning as planner or verifier_worker"
		if tErr != nil {
			msg += " (" + tErr.Error() + ")"
		}
		rep.Warnings = append(rep.Warnings, msg)
	}
	return rep
}

// ValidateLocalToolSupport is a tiny helper used in tests and config checks.
func ValidateLocalToolSupport(format llm.Format, baseURL string) bool {
	return format != llm.FormatAnthropic && IsLocalEndpoint(baseURL)
}
