package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// TaskReportCounts summarizes finding counts and proof quality stored with a snapshot.
type TaskReportCounts struct {
	Total           int `json:"total"`
	Critical        int `json:"critical"`
	High            int `json:"high"`
	Medium          int `json:"medium"`
	Low             int `json:"low"`
	UnverifiedLeads int `json:"unverified_leads"`
	StrongProof     int `json:"strong_proof"`
	ModerateProof   int `json:"moderate_proof"`
	WeakProof       int `json:"weak_proof"`
	KEVCount        int `json:"kev_count,omitempty"`
	EPSSHighCount   int `json:"epss_high_count,omitempty"`
	ZeroDayCount    int `json:"zero_day_count,omitempty"`
	SLAOverdueCount int `json:"sla_overdue_count,omitempty"`
	P0Count         int `json:"p0_count,omitempty"`
	P1Count         int `json:"p1_count,omitempty"`
}

// TaskReportSummary is returned in report history listings (without heavy HTML/MD bodies).
type TaskReportSummary struct {
	ID                int64            `json:"id"`
	TaskID            int64            `json:"task_id"`
	Kind              string           `json:"kind"` // live | paused | stopped | final
	Title             string           `json:"title"`
	TaskStatus        string           `json:"task_status"`
	IncludeUnverified bool             `json:"include_unverified"`
	Counts            TaskReportCounts `json:"counts"`
	HardeningScore    int              `json:"hardening_score"`
	CreatedAt         time.Time        `json:"created_at"`
}

// TaskReport holds the full immutable snapshot content.
type TaskReport struct {
	TaskReportSummary
	MarkdownBody string `json:"markdown_body,omitempty"`
	HTMLBody     string `json:"html_body,omitempty"`
	SARIFBody    string `json:"sarif_body,omitempty"`
	FindingsJSON string `json:"findings_json,omitempty"`
	CSVBody      string `json:"csv_body,omitempty"`
	BundleSHA256 string `json:"bundle_sha256,omitempty"`
}

// ValidTaskReportKind normalizes a snapshot kind.
func ValidTaskReportKind(k string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(k)) {
	case "", "live":
		return "live", true
	case "paused":
		return "paused", true
	case "stopped":
		return "stopped", true
	case "final":
		return "final", true
	case "cve_final":
		return "cve_final", true
	default:
		return "", false
	}
}

// SaveTaskReport persists a new immutable report snapshot.
func (d *DB) SaveTaskReport(r TaskReport) (*TaskReportSummary, error) {
	if r.TaskID <= 0 {
		return nil, fmt.Errorf("invalid task_id")
	}
	kind, ok := ValidTaskReportKind(r.Kind)
	if !ok {
		return nil, fmt.Errorf("invalid report kind %q", r.Kind)
	}
	countsRaw, _ := json.Marshal(r.Counts)
	var out TaskReportSummary
	var rawOut []byte
	err := d.QueryRow(`
INSERT INTO task_reports(task_id, kind, title, task_status, include_unverified, counts_json, hardening_score, markdown_body, html_body, sarif_body, findings_json, csv_body, bundle_sha256)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
RETURNING id, task_id, kind, title, task_status, include_unverified, counts_json, hardening_score, created_at`,
		r.TaskID, kind, strings.TrimSpace(r.Title), strings.TrimSpace(r.TaskStatus),
		r.IncludeUnverified, string(countsRaw), r.HardeningScore,
		r.MarkdownBody, r.HTMLBody, r.SARIFBody, r.FindingsJSON, r.CSVBody, r.BundleSHA256,
	).Scan(&out.ID, &out.TaskID, &out.Kind, &out.Title, &out.TaskStatus,
		&out.IncludeUnverified, &rawOut, &out.HardeningScore, &out.CreatedAt)
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(rawOut, &out.Counts)
	return &out, nil
}

// ListTaskReports lists snapshots for taskID (newest first).
func (d *DB) ListTaskReports(taskID int64) ([]TaskReportSummary, error) {
	if d == nil || taskID <= 0 {
		return []TaskReportSummary{}, nil
	}
	rows, err := d.Query(`
SELECT id, task_id, kind, title, task_status, include_unverified, counts_json, hardening_score, created_at
FROM task_reports
WHERE task_id = $1
ORDER BY id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]TaskReportSummary, 0)
	for rows.Next() {
		var s TaskReportSummary
		var raw []byte
		if err := rows.Scan(&s.ID, &s.TaskID, &s.Kind, &s.Title, &s.TaskStatus,
			&s.IncludeUnverified, &raw, &s.HardeningScore, &s.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(raw, &s.Counts)
		out = append(out, s)
	}
	return out, rows.Err()
}

// GetTaskReport loads one saved snapshot belonging to taskID.
func (d *DB) GetTaskReport(taskID, reportID int64) (*TaskReport, error) {
	var r TaskReport
	var raw []byte
	err := d.QueryRow(`
SELECT id, task_id, kind, title, task_status, include_unverified, counts_json, hardening_score,
       markdown_body, html_body, sarif_body, COALESCE(findings_json, ''), COALESCE(csv_body, ''), COALESCE(bundle_sha256, ''), created_at
FROM task_reports
WHERE task_id = $1 AND id = $2`, taskID, reportID).Scan(
		&r.ID, &r.TaskID, &r.Kind, &r.Title, &r.TaskStatus, &r.IncludeUnverified,
		&raw, &r.HardeningScore, &r.MarkdownBody, &r.HTMLBody, &r.SARIFBody, &r.FindingsJSON, &r.CSVBody, &r.BundleSHA256, &r.CreatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(raw, &r.Counts)
	return &r, nil
}
