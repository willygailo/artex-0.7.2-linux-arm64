package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

type stubTool struct {
	name string
	res  actool.Result
}

func (s *stubTool) Name() string                      { return s.name }
func (s *stubTool) Description() string               { return "stub" }
func (s *stubTool) Prompt() string                    { return "" }
func (s *stubTool) InputSchema() map[string]any       { return map[string]any{"type": "object"} }
func (s *stubTool) IsReadOnly(json.RawMessage) bool   { return true }
func (s *stubTool) IsConcurrencySafe(json.RawMessage) bool { return true }
func (s *stubTool) CheckPermissions(context.Context, json.RawMessage, permission.Context) permission.Decision {
	return permission.Decision{}
}
func (s *stubTool) Call(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
	return s.res, nil
}

func TestHardenedTool_UntrustedBoundary(t *testing.T) {
	t.Setenv("ARTEX_UNTRUSTED_BOUNDARY", "")

	// External tool output gets nonce-framed.
	ext := wrapHardened(&stubTool{name: "Bash", res: actool.Text("hello target")}, newFailLoopTracker(3))
	res, err := ext.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	out := res.Flatten()
	if !strings.Contains(out, "<<<UNTRUSTED_TOOL_OUTPUT_") || !strings.Contains(out, "hello target") {
		t.Fatalf("expected untrusted boundary markers, got: %q", out)
	}

	// Internal DB tool stays untouched so structured JSON isn't altered.
	internal := wrapHardened(&stubTool{name: "record_fact", res: actool.Text(`{"ok":true}`)}, newFailLoopTracker(3))
	ires, err := internal.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if ires.Flatten() != `{"ok":true}` {
		t.Fatalf("internal tool output should be untouched, got: %q", ires.Flatten())
	}

	// Explicit off disables boundary framing.
	t.Setenv("ARTEX_UNTRUSTED_BOUNDARY", "0")
	offRes, err := ext.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if strings.Contains(offRes.Flatten(), "UNTRUSTED_TOOL_OUTPUT") {
		t.Fatalf("expected boundary disabled when ARTEX_UNTRUSTED_BOUNDARY=0, got: %q", offRes.Flatten())
	}
}

func TestHardenedTool_FailLoopGuard(t *testing.T) {
	t.Setenv("ARTEX_UNTRUSTED_BOUNDARY", "0")
	tracker := newFailLoopTracker(3)

	s := &stubTool{name: "Bash", res: actool.Result{
		Content: []llm.ContentBlock{llm.TextBlock("bash: bbot: command not found")},
		IsError: true,
	}}
	tool := wrapHardened(s, tracker)

	// First two identical errors should NOT trigger the pivot hint yet.
	for i := 1; i <= 2; i++ {
		res, err := tool.Call(context.Background(), json.RawMessage(`{}`), nil)
		if err != nil {
			t.Fatalf("call %d err: %v", i, err)
		}
		if strings.Contains(res.Flatten(), "[ARTEX LOOP GUARD]") {
			t.Fatalf("call %d triggered loop guard too early", i)
		}
	}

	// Third identical error MUST trigger the targeted pivot hint.
	res, err := tool.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("call 3 err: %v", err)
	}
	flat := res.Flatten()
	if !strings.Contains(flat, "[ARTEX LOOP GUARD category=missing_binary]") || !strings.Contains(flat, "subfinder/dig") {
		t.Fatalf("expected loop guard command-not-found pivot hint, got: %q", flat)
	}

	cat, advice := StructuredFallbackAdvice("Bash", "dial tcp 192.0.2.1:443: i/o timeout")
	if cat != "unreachable" || !strings.Contains(advice, "negative fact") {
		t.Fatalf("unexpected unreachable fallback: cat=%q advice=%q", cat, advice)
	}

	// Success resets the streak.
	s.res = actool.Text("ok")
	if _, err := tool.Call(context.Background(), json.RawMessage(`{}`), nil); err != nil {
		t.Fatalf("reset call err: %v", err)
	}
	s.res = actool.Errorf("HTTP 429 too many requests")
	rAfter, _ := tool.Call(context.Background(), json.RawMessage(`{}`), nil)
	if strings.Contains(rAfter.Flatten(), "[ARTEX LOOP GUARD]") {
		t.Fatalf("expected streak reset after success, got: %q", rAfter.Flatten())
	}
}

func TestHardenedTool_AntiPollGuard(t *testing.T) {
	t.Setenv("ARTEX_UNTRUSTED_BOUNDARY", "0")
	t.Setenv("ARTEX_ANTIPOLL_REPEAT", "3")

	s := &stubTool{name: "Bash", res: actool.Text("status: pending")}
	tool := wrapHardened(s, newFailLoopTracker(3))
	in := json.RawMessage(`{"command":"check-status"}`)

	for i := 1; i <= 2; i++ {
		res, err := tool.Call(context.Background(), in, nil)
		if err != nil {
			t.Fatalf("call %d err: %v", i, err)
		}
		if strings.Contains(res.Flatten(), "[ARTEX ANTI-POLL GUARD]") {
			t.Fatalf("call %d triggered anti-poll guard too early", i)
		}
	}

	res, err := tool.Call(context.Background(), in, nil)
	if err != nil {
		t.Fatalf("call 3 err: %v", err)
	}
	if !strings.Contains(res.Flatten(), "[ARTEX ANTI-POLL GUARD]") {
		t.Fatalf("expected anti-poll guard hint on 3rd identical poll, got: %q", res.Flatten())
	}

	// Changed response resets the poll streak.
	s.res = actool.Text("status: done")
	rChanged, _ := tool.Call(context.Background(), in, nil)
	if strings.Contains(rChanged.Flatten(), "[ARTEX ANTI-POLL GUARD]") {
		t.Fatalf("expected poll streak reset on changed result, got: %q", rChanged.Flatten())
	}

	// Explicit 0 disables anti-poll guard.
	t.Setenv("ARTEX_ANTIPOLL_REPEAT", "0")
	disabled := wrapHardened(&stubTool{name: "Bash", res: actool.Text("same")}, newFailLoopTracker(3))
	for i := 0; i < 4; i++ {
		r, _ := disabled.Call(context.Background(), in, nil)
		if strings.Contains(r.Flatten(), "[ARTEX ANTI-POLL GUARD]") {
			t.Fatalf("expected anti-poll guard disabled when ARTEX_ANTIPOLL_REPEAT=0")
		}
	}

	// Internal DB/graph tool is skipped by default to avoid false positives.
	t.Setenv("ARTEX_ANTIPOLL_REPEAT", "2")
	t.Setenv("ARTEX_ANTIPOLL_EXTRA_TOOLS", "")
	internal := wrapHardened(&stubTool{name: "record_fact", res: actool.Text(`{"ok":true}`)}, newFailLoopTracker(3))
	for i := 0; i < 3; i++ {
		r, _ := internal.Call(context.Background(), in, nil)
		if strings.Contains(r.Flatten(), "[ARTEX ANTI-POLL GUARD]") {
			t.Fatalf("internal tool record_fact should not trigger anti-poll guard by default")
		}
	}

	// ARTEX_ANTIPOLL_EXTRA_TOOLS opts a custom tool prefix into anti-poll tracking.
	t.Setenv("ARTEX_ANTIPOLL_EXTRA_TOOLS", "custom_*")
	custom := wrapHardened(&stubTool{name: "custom_status", res: actool.Text("waiting")}, newFailLoopTracker(3))
	_, _ = custom.Call(context.Background(), in, nil)
	rc, _ := custom.Call(context.Background(), in, nil)
	if !strings.Contains(rc.Flatten(), "[ARTEX ANTI-POLL GUARD]") {
		t.Fatalf("expected extra tool pattern custom_* to trigger anti-poll guard, got: %q", rc.Flatten())
	}
}

func TestNoiseAndUABlock(t *testing.T) {
	t.Setenv("ARTEX_NOISE_PROFILE", "")
	t.Setenv("ARTEX_TARGET_USER_AGENT", "")
	if got := noiseAndUABlock(); got != "" {
		t.Fatalf("expected empty block when unset, got %q", got)
	}

	t.Setenv("ARTEX_NOISE_PROFILE", "quiet")
	t.Setenv("ARTEX_TARGET_USER_AGENT", "ARTEX-Authorized-Test/1.0")
	got := noiseAndUABlock()
	if !strings.Contains(got, "QUIET") || !strings.Contains(got, "ARTEX-Authorized-Test/1.0") {
		t.Fatalf("expected quiet profile and UA in block, got %q", got)
	}

	t.Setenv("ARTEX_NOISE_PROFILE", "off")
	t.Setenv("ARTEX_TARGET_USER_AGENT", "")
	if got := noiseAndUABlock(); got != "" {
		t.Fatalf("expected empty block for off profile, got %q", got)
	}
}
