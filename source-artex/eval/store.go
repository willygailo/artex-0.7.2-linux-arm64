package eval

import (
	"context"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

// Store wraps *db.DB for analyst triage feedback and golden benchmark runs.
type Store struct {
	DB *db.DB
}

func NewStore(pg *db.DB) *Store { return &Store{DB: pg} }

// InsertTriageFeedback persists a redacted analyst triage correction.
func (s *Store) InsertTriageFeedback(ctx context.Context, e FeedbackEntry) (FeedbackEntry, error) {
	e.Reason = guard.RedactSecrets(e.Reason)
	err := s.DB.QueryRowContext(ctx, `
		INSERT INTO triage_feedback (finding_id, verdict, previous_sev, adjusted_sev, reason, reviewer)
		VALUES ($1, $2, NULLIF($3,''), NULLIF($4,''), $5, $6)
		RETURNING id, created_at
	`, e.FindingID, e.Verdict, e.PreviousSev, e.AdjustedSev, e.Reason, e.Reviewer).
		Scan(&e.ID, &e.CreatedAt)
	return e, err
}

// ListTriageFeedback returns recent analyst feedback entries.
func (s *Store) ListTriageFeedback(ctx context.Context, limit int) ([]FeedbackEntry, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.DB.QueryContext(ctx, `
		SELECT id, finding_id, verdict, COALESCE(previous_sev,''), COALESCE(adjusted_sev,''), reason, reviewer, created_at
		FROM triage_feedback
		ORDER BY created_at DESC, id DESC
		LIMIT $1
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FeedbackEntry
	for rows.Next() {
		var e FeedbackEntry
		if err := rows.Scan(&e.ID, &e.FindingID, &e.Verdict, &e.PreviousSev, &e.AdjustedSev, &e.Reason, &e.Reviewer, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// InsertEvalRun saves one benchmark run summary.
func (s *Store) InsertEvalRun(ctx context.Context, r RunScore) (RunScore, error) {
	err := s.DB.QueryRowContext(ctx, `
		INSERT INTO eval_runs (model_profile, prompt_version, fp_precision, citation_rate, redaction_pass, total_cases, passed_cases)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING id, created_at
	`, r.ModelProfile, r.PromptVersion, r.FPPrecision, r.CitationRate, r.RedactionPass, r.TotalCases, r.PassedCases).
		Scan(&r.ID, &r.CreatedAt)
	return r, err
}

// ListEvalRuns returns recent evaluation benchmark runs newest-first.
func (s *Store) ListEvalRuns(ctx context.Context, limit int) ([]RunScore, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	rows, err := s.DB.QueryContext(ctx, `
		SELECT id, model_profile, prompt_version, fp_precision, citation_rate, redaction_pass, total_cases, passed_cases, created_at
		FROM eval_runs
		ORDER BY created_at DESC, id DESC
		LIMIT $1
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RunScore
	for rows.Next() {
		var r RunScore
		if err := rows.Scan(&r.ID, &r.ModelProfile, &r.PromptVersion, &r.FPPrecision, &r.CitationRate, &r.RedactionPass, &r.TotalCases, &r.PassedCases, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
