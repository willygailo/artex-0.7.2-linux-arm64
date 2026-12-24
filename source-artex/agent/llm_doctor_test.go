package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestIsLocalEndpointAndEffectiveAPIKey(t *testing.T) {
	locals := []string{
		"http://127.0.0.1:11434/v1",
		"http://localhost:8080/v1",
		"http://ollama:11434/v1",
		"http://vllm:8000/v1",
		"http://192.168.1.50:11434/v1",
		"http://10.0.0.5:8000/v1",
	}
	for _, u := range locals {
		if !IsLocalEndpoint(u) {
			t.Fatalf("expected %q to be treated as local", u)
		}
		cfg := ConfigFrom("openai", "qwen2.5:7b", u, "", "")
		if got := cfg.EffectiveAPIKey(); got != "local-no-key" {
			t.Fatalf("%q expected sentinel key, got %q", u, got)
		}
	}
	remotes := []string{
		"",
		"https://api.openai.com/v1",
		"https://api.anthropic.com",
		"http://203.0.113.10:11434/v1",
		"ftp://localhost/v1",
	}
	for _, u := range remotes {
		if IsLocalEndpoint(u) {
			t.Fatalf("expected %q NOT to be treated as local", u)
		}
		cfg := ConfigFrom("openai", "gpt-4o", u, "", "")
		if got := cfg.EffectiveAPIKey(); got != "" {
			t.Fatalf("%q expected empty effective key, got %q", u, got)
		}
	}
	if !ValidateLocalToolSupport(llm.FormatOpenAI, "http://ollama:11434/v1") {
		t.Fatal("expected local openai endpoint to allow keyless mode")
	}
	if ValidateLocalToolSupport(llm.FormatAnthropic, "http://127.0.0.1:8080") {
		t.Fatal("anthropic format must not use keyless local sentinel")
	}
}

func TestFromEnvAcceptsKeylessLocalOllama(t *testing.T) {
	t.Setenv("ARTEX_LLM_PROVIDER", "")
	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("ARTEX_LLM_BASE_URL", "http://ollama:11434/v1")
	t.Setenv("ARTEX_LLM_MODEL", "qwen2.5:7b")

	cfg, ok := FromEnv()
	if !ok {
		t.Fatal("expected FromEnv ok=true for keyless local base URL")
	}
	if cfg.EffectiveAPIKey() != "local-no-key" || cfg.Format != llm.FormatOpenAI {
		t.Fatalf("unexpected cfg: %+v", cfg)
	}
}

func TestRunLLMDoctorToolCallPass(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		bodyBytes, _ := io.ReadAll(r.Body)
		hasDoctorTool := strings.Contains(string(bodyBytes), "doctor_echo")
		if !hasDoctorTool || calls >= 3 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "chatcmpl-1", "object": "chat.completion", "model": "mock-local",
				"choices": []map[string]any{{
					"index": 0, "finish_reason": "stop",
					"message": map[string]any{"role": "assistant", "content": "OK"},
				}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "chatcmpl-2", "object": "chat.completion", "model": "mock-local",
			"choices": []map[string]any{{
				"index": 0, "finish_reason": "tool_calls",
				"message": map[string]any{
					"role": "assistant", "content": "",
					"tool_calls": []map[string]any{{
						"id": "call_1", "type": "function",
						"function": map[string]any{"name": "doctor_echo", "arguments": `{"nonce":"artex-ok"}`},
					}},
				},
			}},
		})
	}))
	defer srv.Close()

	cfg := ConfigFrom("openai", "mock-local", srv.URL+"/v1", "", "")
	cfg.Stream = false
	rep := RunLLMDoctor(context.Background(), cfg)
	if !rep.OK || !rep.Reachable || !rep.ToolCallOK || !rep.JSONValid {
		t.Fatalf("expected full doctor pass, got %+v", rep)
	}
	if rep.RecommendedRole != "planner_and_worker" || !rep.LocalEndpoint {
		t.Fatalf("unexpected recommendation: %+v", rep)
	}
	if strings.TrimSpace(rep.Error) != "" {
		t.Fatalf("unexpected error: %s", rep.Error)
	}
}
