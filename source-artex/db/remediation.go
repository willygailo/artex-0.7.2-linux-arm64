package db

import (
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// RemediationRecord tracks patch management, mitigations, compensating controls,
// retesting, and regression notes for one finding (features 66-77).
type RemediationRecord struct {
	ID                   int64      `json:"id"`
	FindingID            int64      `json:"finding_id"`
	State                string     `json:"state"` // open|in_progress|mitigated|patched|verified|accepted|wont_fix
	Owner                string     `json:"owner"`
	TicketRef            string     `json:"ticket_ref"`
	TargetVersion        string     `json:"target_version"`
	PatchURL             string     `json:"patch_url"`
	PatchAvailable       bool       `json:"patch_available"`
	BackportStatus       string     `json:"backport_status"` // unknown|backported|not_backported|upstream_only
	HardeningActions     string     `json:"hardening_actions"`
	MitigationSteps      string     `json:"mitigation_steps"`
	CompensatingControls string     `json:"compensating_controls"`
	RegressionNotes      string     `json:"regression_notes"`
	RetestID             *int64     `json:"retest_id,omitempty"`
	DueAt                *time.Time `json:"due_at,omitempty"`
	PatchedAt            *time.Time `json:"patched_at,omitempty"`
	VerifiedAt           *time.Time `json:"verified_at,omitempty"`
	UpdatedAt            time.Time  `json:"updated_at"`
}

// ValidRemediationState validates a remediation state string.
func ValidRemediationState(s string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "open":
		return "open", true
	case "in_progress", "mitigated", "patched", "verified", "accepted", "wont_fix":
		return strings.ToLower(strings.TrimSpace(s)), true
	default:
		return "", false
	}
}

// GetRemediation loads the remediation record for findingID (nil if none exists).
func (d *DB) GetRemediation(findingID int64) (*RemediationRecord, error) {
	if d == nil || findingID <= 0 {
		return nil, nil
	}
	var r RemediationRecord
	var retestID sql.NullInt64
	var dueAt, patchedAt, verifiedAt sql.NullTime
	err := d.QueryRow(`
SELECT id, finding_id, state, owner, ticket_ref, target_version, patch_url, patch_available,
       backport_status, hardening_actions, mitigation_steps, compensating_controls,
       regression_notes, retest_id, due_at, patched_at, verified_at, updated_at
FROM remediation_records WHERE finding_id=$1`, findingID).Scan(
		&r.ID, &r.FindingID, &r.State, &r.Owner, &r.TicketRef, &r.TargetVersion, &r.PatchURL, &r.PatchAvailable,
		&r.BackportStatus, &r.HardeningActions, &r.MitigationSteps, &r.CompensatingControls,
		&r.RegressionNotes, &retestID, &dueAt, &patchedAt, &verifiedAt, &r.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if retestID.Valid {
		v := retestID.Int64
		r.RetestID = &v
	}
	if dueAt.Valid {
		t := dueAt.Time
		r.DueAt = &t
	}
	if patchedAt.Valid {
		t := patchedAt.Time
		r.PatchedAt = &t
	}
	if verifiedAt.Valid {
		t := verifiedAt.Time
		r.VerifiedAt = &t
	}
	return &r, nil
}

// UpsertRemediation saves remediation metadata and mirrors compensating_controls
// and fixed/target version back onto findings for fast dashboard queries & reports.
func (d *DB) UpsertRemediation(r RemediationRecord) (*RemediationRecord, error) {
	if d == nil || r.FindingID <= 0 {
		return nil, fmt.Errorf("finding_id is required")
	}
	state, ok := ValidRemediationState(r.State)
	if !ok {
		return nil, fmt.Errorf("invalid remediation state %q", r.State)
	}
	bp := strings.ToLower(strings.TrimSpace(r.BackportStatus))
	if bp == "" {
		bp = "unknown"
	}
	now := time.Now().UTC()
	if (state == "patched" || state == "verified") && r.PatchedAt == nil {
		r.PatchedAt = &now
	}
	if state == "verified" && r.VerifiedAt == nil {
		r.VerifiedAt = &now
	}
	var out RemediationRecord
	var retestID sql.NullInt64
	var dueAt, patchedAt, verifiedAt sql.NullTime
	err := d.QueryRow(`
INSERT INTO remediation_records(
    finding_id, state, owner, ticket_ref, target_version, patch_url, patch_available,
    backport_status, hardening_actions, mitigation_steps, compensating_controls,
    regression_notes, retest_id, due_at, patched_at, verified_at, updated_at
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,now())
ON CONFLICT (finding_id) DO UPDATE SET
    state                 = EXCLUDED.state,
    owner                 = EXCLUDED.owner,
    ticket_ref            = EXCLUDED.ticket_ref,
    target_version        = EXCLUDED.target_version,
    patch_url             = EXCLUDED.patch_url,
    patch_available       = EXCLUDED.patch_available,
    backport_status       = EXCLUDED.backport_status,
    hardening_actions     = EXCLUDED.hardening_actions,
    mitigation_steps      = EXCLUDED.mitigation_steps,
    compensating_controls = EXCLUDED.compensating_controls,
    regression_notes      = EXCLUDED.regression_notes,
    retest_id             = COALESCE(EXCLUDED.retest_id, remediation_records.retest_id),
    due_at                = COALESCE(EXCLUDED.due_at, remediation_records.due_at),
    patched_at            = COALESCE(EXCLUDED.patched_at, remediation_records.patched_at),
    verified_at           = COALESCE(EXCLUDED.verified_at, remediation_records.verified_at),
    updated_at            = now()
RETURNING id, finding_id, state, owner, ticket_ref, target_version, patch_url, patch_available,
          backport_status, hardening_actions, mitigation_steps, compensating_controls,
          regression_notes, retest_id, due_at, patched_at, verified_at, updated_at`,
		r.FindingID, state, strings.TrimSpace(r.Owner), strings.TrimSpace(r.TicketRef),
		strings.TrimSpace(r.TargetVersion), strings.TrimSpace(r.PatchURL), r.PatchAvailable,
		bp, strings.TrimSpace(r.HardeningActions), strings.TrimSpace(r.MitigationSteps),
		strings.TrimSpace(r.CompensatingControls), strings.TrimSpace(r.RegressionNotes),
		r.RetestID, r.DueAt, r.PatchedAt, r.VerifiedAt,
	).Scan(
		&out.ID, &out.FindingID, &out.State, &out.Owner, &out.TicketRef, &out.TargetVersion,
		&out.PatchURL, &out.PatchAvailable, &out.BackportStatus, &out.HardeningActions,
		&out.MitigationSteps, &out.CompensatingControls, &out.RegressionNotes,
		&retestID, &dueAt, &patchedAt, &verifiedAt, &out.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	if retestID.Valid {
		v := retestID.Int64
		out.RetestID = &v
	}
	if dueAt.Valid {
		t := dueAt.Time
		out.DueAt = &t
	}
	if patchedAt.Valid {
		t := patchedAt.Time
		out.PatchedAt = &t
	}
	if verifiedAt.Valid {
		t := verifiedAt.Time
		out.VerifiedAt = &t
	}
	// Mirror key tracking fields onto findings.
	_, _ = d.Exec(`UPDATE findings SET
		compensating_controls = $2,
		patch_available       = patch_available OR $3,
		fixed_version         = CASE WHEN $4 <> '' THEN $4 ELSE fixed_version END,
		sla_due_at            = COALESCE($5, sla_due_at)
		WHERE id = $1`, out.FindingID, out.CompensatingControls, out.PatchAvailable, out.TargetVersion, out.DueAt)
	return &out, nil
}
