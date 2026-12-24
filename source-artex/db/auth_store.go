package db

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// AuthUser models an optional multi-operator RBAC account for approval separation.
type AuthUser struct {
	ID           int64     `json:"id"`
	Username     string    `json:"username"`
	PasswordHash string    `json:"-"`
	Role         string    `json:"role"` // admin | operator | approver | viewer
	Disabled     bool      `json:"disabled"`
	CreatedAt    time.Time `json:"created_at"`
}

// RoEAuditEntry records every authorization update or revocation event.
type RoEAuditEntry struct {
	ID        int64     `json:"id"`
	TaskID    int64     `json:"task_id"`
	Actor     string    `json:"actor"`
	Action    string    `json:"action"` // upsert | revoke
	AuthRef   string    `json:"auth_ref,omitempty"`
	Profile   string    `json:"profile,omitempty"`
	Note      string    `json:"note,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// EnsureAuthSchema creates additive tables for persistent JWT revocation, token
// versioning, optional RBAC accounts, RoE audit logs, and immutable report snapshots.
func (d *DB) EnsureAuthSchema() error {
	if d == nil {
		return nil
	}
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS revoked_jwts (
			jti TEXT PRIMARY KEY,
			expires_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS auth_state (
			id INT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
			token_version INT NOT NULL DEFAULT 1,
			updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
		)`,
		`INSERT INTO auth_state(id, token_version) VALUES (1, 1) ON CONFLICT (id) DO NOTHING`,
		`CREATE TABLE IF NOT EXISTS approval_users (
			id BIGSERIAL PRIMARY KEY,
			username TEXT UNIQUE NOT NULL,
			password_hash TEXT NOT NULL,
			role TEXT NOT NULL CHECK (role IN ('admin','operator','approver','viewer')),
			disabled BOOLEAN NOT NULL DEFAULT false,
			created_at TIMESTAMPTZ NOT NULL DEFAULT now()
		)`,
		`CREATE TABLE IF NOT EXISTS roe_audit_log (
			id BIGSERIAL PRIMARY KEY,
			task_id BIGINT NOT NULL,
			actor TEXT NOT NULL,
			action TEXT NOT NULL,
			auth_ref TEXT NOT NULL DEFAULT '',
			profile TEXT NOT NULL DEFAULT '',
			note TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMPTZ NOT NULL DEFAULT now()
		)`,
		`ALTER TABLE task_reports ADD COLUMN IF NOT EXISTS findings_json TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE task_reports ADD COLUMN IF NOT EXISTS csv_body TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE task_reports ADD COLUMN IF NOT EXISTS bundle_sha256 TEXT NOT NULL DEFAULT ''`,
	}
	for _, stmt := range stmts {
		if _, err := d.Exec(stmt); err != nil {
			return fmt.Errorf("ensure auth/report schema: %w", err)
		}
	}
	return nil
}

// RevokeJWT persists a revoked JWT jti until exp and prunes expired rows.
func (d *DB) RevokeJWT(jti string, exp time.Time) error {
	if d == nil || strings.TrimSpace(jti) == "" {
		return nil
	}
	_, _ = d.Exec(`DELETE FROM revoked_jwts WHERE expires_at < now()`)
	_, err := d.Exec(
		`INSERT INTO revoked_jwts(jti, expires_at) VALUES ($1, $2) ON CONFLICT (jti) DO UPDATE SET expires_at = EXCLUDED.expires_at`,
		jti, exp,
	)
	return err
}

// IsJWTRevoked reports whether jti is persistently revoked and unexpired.
func (d *DB) IsJWTRevoked(jti string) (bool, error) {
	if d == nil || strings.TrimSpace(jti) == "" {
		return false, nil
	}
	var exists int
	err := d.QueryRow(`SELECT 1 FROM revoked_jwts WHERE jti = $1 AND expires_at > now()`, jti).Scan(&exists)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return exists == 1, nil
}

// GetTokenVersion returns the active global JWT version counter (defaults to 1).
func (d *DB) GetTokenVersion() (int, error) {
	if d == nil {
		return 1, nil
	}
	var v int
	err := d.QueryRow(`SELECT token_version FROM auth_state WHERE id = 1`).Scan(&v)
	if err == sql.ErrNoRows {
		return 1, nil
	}
	return v, err
}

// BumpTokenVersion increments token_version so all previously issued JWTs become invalid.
func (d *DB) BumpTokenVersion() (int, error) {
	if d == nil {
		return 1, nil
	}
	var v int
	err := d.QueryRow(`
		INSERT INTO auth_state(id, token_version, updated_at) VALUES (1, 2, now())
		ON CONFLICT (id) DO UPDATE SET token_version = auth_state.token_version + 1, updated_at = now()
		RETURNING token_version
	`).Scan(&v)
	return v, err
}

// GetApprovalUser looks up an optional RBAC user by username.
func (d *DB) GetApprovalUser(username string) (*AuthUser, error) {
	if d == nil {
		return nil, nil
	}
	var u AuthUser
	err := d.QueryRow(`SELECT id, username, password_hash, role, disabled, created_at FROM approval_users WHERE username = $1`, strings.TrimSpace(username)).
		Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.Disabled, &u.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

// RecordRoEAudit appends an immutable authorization change or revocation record.
func (d *DB) RecordRoEAudit(ctx context.Context, entry RoEAuditEntry) error {
	if d == nil {
		return nil
	}
	actor := strings.TrimSpace(entry.Actor)
	if actor == "" {
		actor = "ARTEX"
	}
	_, err := d.ExecContext(ctx, `
		INSERT INTO roe_audit_log(task_id, actor, action, auth_ref, profile, note)
		VALUES ($1, $2, $3, $4, $5, $6)
	`, entry.TaskID, actor, strings.TrimSpace(entry.Action), strings.TrimSpace(entry.AuthRef), strings.TrimSpace(entry.Profile), strings.TrimSpace(entry.Note))
	return err
}

// ValidAuthRole validates supported RBAC roles.
func ValidAuthRole(role string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "admin", "operator", "approver", "viewer":
		return strings.ToLower(strings.TrimSpace(role)), true
	default:
		return "", false
	}
}

// ListApprovalUsers lists all optional RBAC accounts without password hashes.
func (d *DB) ListApprovalUsers() ([]AuthUser, error) {
	if d == nil {
		return []AuthUser{}, nil
	}
	rows, err := d.Query(`SELECT id, username, role, disabled, created_at FROM approval_users ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]AuthUser, 0)
	for rows.Next() {
		var u AuthUser
		if err := rows.Scan(&u.ID, &u.Username, &u.Role, &u.Disabled, &u.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// CreateApprovalUser inserts a new optional RBAC account.
func (d *DB) CreateApprovalUser(username, passwordHash, role string) (*AuthUser, error) {
	if d == nil {
		return nil, fmt.Errorf("database unavailable")
	}
	uName := strings.TrimSpace(username)
	if uName == "" || strings.EqualFold(uName, "ARTEX") {
		return nil, fmt.Errorf("invalid or reserved username")
	}
	normRole, ok := ValidAuthRole(role)
	if !ok {
		return nil, fmt.Errorf("invalid role %q", role)
	}
	var u AuthUser
	err := d.QueryRow(
		`INSERT INTO approval_users(username, password_hash, role, disabled) VALUES ($1, $2, $3, false)
		 RETURNING id, username, role, disabled, created_at`,
		uName, passwordHash, normRole,
	).Scan(&u.ID, &u.Username, &u.Role, &u.Disabled, &u.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &u, nil
}

// UpdateApprovalUser updates role and/or disabled status for an RBAC account.
func (d *DB) UpdateApprovalUser(id int64, role *string, disabled *bool) (*AuthUser, error) {
	if d == nil || id <= 0 {
		return nil, fmt.Errorf("invalid user id")
	}
	if role != nil {
		normRole, ok := ValidAuthRole(*role)
		if !ok {
			return nil, fmt.Errorf("invalid role %q", *role)
		}
		if _, err := d.Exec(`UPDATE approval_users SET role = $1 WHERE id = $2`, normRole, id); err != nil {
			return nil, err
		}
	}
	if disabled != nil {
		if _, err := d.Exec(`UPDATE approval_users SET disabled = $1 WHERE id = $2`, *disabled, id); err != nil {
			return nil, err
		}
	}
	var u AuthUser
	err := d.QueryRow(`SELECT id, username, role, disabled, created_at FROM approval_users WHERE id = $1`, id).
		Scan(&u.ID, &u.Username, &u.Role, &u.Disabled, &u.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

// ListRoEAudit returns recent immutable RoE audit entries (optionally filtered by taskID).
func (d *DB) ListRoEAudit(taskID int64, limit int) ([]RoEAuditEntry, error) {
	if d == nil {
		return []RoEAuditEntry{}, nil
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var rows *sql.Rows
	var err error
	if taskID > 0 {
		rows, err = d.Query(`SELECT id, task_id, actor, action, auth_ref, profile, note, created_at FROM roe_audit_log WHERE task_id = $1 ORDER BY id DESC LIMIT $2`, taskID, limit)
	} else {
		rows, err = d.Query(`SELECT id, task_id, actor, action, auth_ref, profile, note, created_at FROM roe_audit_log ORDER BY id DESC LIMIT $1`, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]RoEAuditEntry, 0)
	for rows.Next() {
		var e RoEAuditEntry
		if err := rows.Scan(&e.ID, &e.TaskID, &e.Actor, &e.Action, &e.AuthRef, &e.Profile, &e.Note, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ExpireTaskRoE immediately sets a task's RoE expiry to the past so overrides stop.
func (d *DB) ExpireTaskRoE(taskID int64) error {
	if d == nil || taskID <= 0 {
		return fmt.Errorf("invalid task_id")
	}
	_, err := d.Exec(`UPDATE task_roe SET expires_at = now() - interval '1 second', updated_at = now() WHERE task_id = $1`, taskID)
	return err
}
