package agent

import (
	"context"
	"errors"
	"fmt"
)

// AbortCause names why an agent run's context was cancelled. Every cancellation
// site should attach one so the activity trace can report the real initiator.
type AbortCause struct {
	Code  string
	Short string
	Text  string
}

func (c *AbortCause) Error() string { return c.Text }

func cause(code, short, text string) *AbortCause {
	return &AbortCause{Code: code, Short: short, Text: text}
}

// Causef builds a cause that includes runtime-specific detail.
func Causef(code, short, format string, args ...any) *AbortCause {
	return &AbortCause{Code: code, Short: short, Text: fmt.Sprintf(format, args...)}
}

var (
	// Task-level execution context.
	AbortPausedByUser = cause("paused_by_user", "User paused the task",
		"User paused the task via the task control API (POST /api/tasks/{id}/control, action=pause). This Planner/Worker run was cancelled; running intents return to frontier (open) and will be re-claimed and restarted from scratch when resumed.")
	AbortPausedByOrchestrator = cause("paused_by_orchestrator", "Orchestrator agent paused the task",
		"The orchestrator agent called pause_task to pause this task. This Planner/Worker run was cancelled; running intents return to frontier (open) and will resume when the task resumes.")
	AbortTaskDeleted = cause("task_deleted", "Task was deleted",
		"The task is being deleted (DELETE /api/tasks/{id}); the deletion barrier cancelled all running Planner, Worker, and Main Agent runs for this task, and their outputs will be discarded.")
	AbortPausedOnReload = cause("paused_on_reload", "Backend restored the task's paused state",
		"On startup, the backend restored this task's paused state from the database. This run was cancelled; normally no agents are running during recovery.")
	AbortGoalMet = cause("goal_met", "Planner determined task goals are met",
		"The planner determined that task goals are met and marked the task done, then cancelled still-running workers; those intents are marked stopped rather than failed.")
	AbortSettleDrainTimeout = cause("settle_drain_timeout", "Task timeout wrap-up drain expired",
		"After reaching the task timeout, the engine waited for running workers to wrap up gracefully, but the 90s drain grace period expired and a hard cancel was issued; intents are marked exhausted while facts and assets already written during wrap-up are preserved.")

	// Per-work context.
	AbortKilledByPlanner = cause("killed_by_planner", "Planner terminated this intent",
		"The planner called kill_work to terminate this intent, usually because the direction drifted or is no longer valuable; the intent is marked stopped and will not be automatically re-claimed.")
	AbortWorkPausedByUser = cause("work_paused_by_user", "User paused this worker intent",
		"The user paused a running worker. This call was cancelled and the intent moved to paused; already-recorded intents, facts, findings, and activities are preserved, and resuming restarts the intent from scratch.")
	AbortWorkCancelledByUser = cause("work_cancelled_by_user", "User deleted this worker intent",
		"The user deleted a running worker. This call was cancelled; once the worker exits the write path, the server applies the chosen deletion mode—soft delete marks it deleted and preserves all outputs, while hard delete cascades to remove this intent and downstream nodes supported only by it.")
	AbortWorkFinished = cause("work_finished", "Worker finished normally and released context",
		"The worker finished normally and the engine released its context in detachWork. This is not an interruption; if it appears in an abort message, a cancel raced with completion.")
	AbortPausedRaceGuard = cause("paused_race_guard", "Refused to start new run while task is paused",
		"The engine refused to issue a new execution context while the task is paused to prevent a claim-vs-pause race from launching a worker; the claimed intent is returned to the frontier.")

	// Main Agent and standalone conversation contexts.
	AbortChatStoppedByUser = cause("chat_stopped_by_user", "User stopped this chat turn",
		"The user clicked stop to abort the current Main Agent or chat agent turn. Activity recorded so far is preserved and the user can send a new message.")
	AbortChatPausedWithTask = cause("chat_paused_with_task", "Task pause aborted the Main Agent chat",
		"Pausing the task also cancelled the in-flight Main Agent chat turn. Recorded activity is preserved; resuming the task will not automatically replay this message.")
	AbortChatTurnFinished = cause("chat_turn_finished", "Chat turn finished normally and released context",
		"The chat turn finished normally and the server is releasing its context. This is not an interruption; if it appears in an abort message, a cancel raced with completion.")

	// Process-level and per-run hard backstop.
	AbortShutdown = cause("shutdown", "Backend process is shutting down",
		"The backend received SIGINT or SIGTERM and is restarting, updating, or shutting down. All running agents are cancelled; any leftover running intents will be reset to open and re-run on restart.")
	AbortRunHardTimeout = cause("run_hard_timeout", "Per-run hard timeout backstop triggered",
		"This single run exceeded its soft wall-clock budget plus extra grace period, indicating an LLM request or tool hung and prevented normal turn-boundary wrap-up. Inspect the last unreturned tool call before interruption.")
)

// AbortReason resolves the named cause attached to a cancelled run context.
func AbortReason(ctx context.Context) (code, short, text string, ok bool) {
	c := context.Cause(ctx)
	if c == nil {
		return "", "", "", false
	}
	var ac *AbortCause
	if errors.As(c, &ac) {
		return ac.Code, ac.Short, ac.Text, true
	}
	switch {
	case errors.Is(c, context.DeadlineExceeded):
		return "deadline_exceeded", "Upstream context reached deadline",
			"Upstream context reached its deadline without attaching a named cause via WithTimeoutCause: " + c.Error(), true
	case errors.Is(c, context.Canceled):
		return "canceled_no_cause", "Caller did not attach a named cancel cause",
			"Upstream context was cancelled without attaching a named cause via context.WithCancelCause; register a cause in agent/cancelcause.go and wire it at the cancel site", true
	default:
		return "other", firstLine(c.Error(), 80), c.Error(), true
	}
}
