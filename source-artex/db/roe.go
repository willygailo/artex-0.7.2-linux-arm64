package db

import (
	"database/sql"
	"fmt"
	"net"
	"strings"
	"time"
)

// TaskRoE stores per-task Rules of Engagement authorization metadata.
// Built-in global block rules (e.g. .gov / .edu) remain enforced unless the
// task holds an active, unexpired TaskRoE record AND an exact/bounded-CIDR
// task-level allow rule for the specific target.
type TaskRoE struct {
	TaskID    int64      `json:"task_id"`
	Client    string     `json:"client"`
	AuthRef   string     `json:"auth_ref"`
	Approver  string     `json:"approver"`
	Profile   string     `json:"profile"` // conservative | standard | thorough
	Notes     string     `json:"notes"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	UpdatedAt time.Time  `json:"updated_at"`
}

// IsActive reports whether this RoE grants override eligibility at now.
func (r *TaskRoE) IsActive(now time.Time) bool {
	if r == nil {
		return false
	}
	if strings.TrimSpace(r.AuthRef) == "" {
		return false
	}
	if r.ExpiresAt == nil {
		return false
	}
	return r.ExpiresAt.After(now)
}

// ValidRoEProfile normalizes an engagement profile name.
func ValidRoEProfile(p string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "", "standard":
		return "standard", true
	case "conservative":
		return "conservative", true
	case "thorough":
		return "thorough", true
	default:
		return "", false
	}
}

// IsBoundedOverrideRule reports whether a task-level allow rule is specific
// enough to override a built-in global block rule under an active RoE.
// Wildcard fuzzy_* rules are rejected; CIDRs must be /24+ (IPv4) or /64+ (IPv6).
func IsBoundedOverrideRule(r AssetInterceptRule) bool {
	if !r.Enabled || r.Action != "allow" {
		return false
	}
	p := strings.TrimSpace(r.Pattern)
	if p == "" {
		return false
	}
	switch r.Kind {
	case "exact_domain", "exact_ip", "exact_url":
		return true
	case "cidr":
		_, ipnet, err := net.ParseCIDR(p)
		if err != nil {
			return false
		}
		ones, bits := ipnet.Mask.Size()
		if bits == 32 {
			return ones >= 24
		}
		if bits == 128 {
			return ones >= 64
		}
		return false
	default:
		return false
	}
}

// GetTaskRoE returns the RoE record for taskID, or nil if none is set.
func (s *AssetStore) GetTaskRoE(taskID int64) (*TaskRoE, error) {
	if taskID <= 0 || s == nil || s.db == nil {
		return nil, nil
	}
	var r TaskRoE
	var exp sql.NullTime
	err := s.db.QueryRow(`
SELECT task_id, client, auth_ref, approver, profile, notes, expires_at, updated_at
FROM task_roe WHERE task_id=$1`, taskID).Scan(
		&r.TaskID, &r.Client, &r.AuthRef, &r.Approver, &r.Profile, &r.Notes, &exp, &r.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if exp.Valid {
		t := exp.Time
		r.ExpiresAt = &t
	}
	if r.Profile == "" {
		r.Profile = "standard"
	}
	return &r, nil
}

// UpsertTaskRoE persists the RoE record for taskID.
func (s *AssetStore) UpsertTaskRoE(r TaskRoE) (*TaskRoE, error) {
	if r.TaskID <= 0 {
		return nil, fmt.Errorf("invalid task_id")
	}
	prof, ok := ValidRoEProfile(r.Profile)
	if !ok {
		return nil, fmt.Errorf("invalid profile %q (expected conservative, standard, or thorough)", r.Profile)
	}
	var exp any
	if r.ExpiresAt != nil {
		exp = *r.ExpiresAt
	}
	var out TaskRoE
	var outExp sql.NullTime
	err := s.db.QueryRow(`
INSERT INTO task_roe(task_id, client, auth_ref, approver, profile, notes, expires_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, now())
ON CONFLICT (task_id) DO UPDATE SET
    client     = EXCLUDED.client,
    auth_ref   = EXCLUDED.auth_ref,
    approver   = EXCLUDED.approver,
    profile    = EXCLUDED.profile,
    notes      = EXCLUDED.notes,
    expires_at = EXCLUDED.expires_at,
    updated_at = now()
RETURNING task_id, client, auth_ref, approver, profile, notes, expires_at, updated_at`,
		r.TaskID, strings.TrimSpace(r.Client), strings.TrimSpace(r.AuthRef),
		strings.TrimSpace(r.Approver), prof, strings.TrimSpace(r.Notes), exp,
	).Scan(&out.TaskID, &out.Client, &out.AuthRef, &out.Approver, &out.Profile, &out.Notes, &outExp, &out.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if outExp.Valid {
		t := outExp.Time
		out.ExpiresAt = &t
	}
	return &out, nil
}
