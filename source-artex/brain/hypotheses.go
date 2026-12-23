package brain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/Autumn-27/artex/guard"
)

// ValidSurfaceLayers enumerates the 5 canonical infrastructure layers.
var ValidSurfaceLayers = map[string]bool{
	"dns":      true,
	"firewall": true,
	"db":       true,
	"process":  true,
	"files":    true,
}

var validHypothesisConfidence = map[string]bool{
	"inferred": true,
	"observed": true,
	"verified": true,
	"refuted":  true,
}

var validHypothesisStatus = map[string]bool{
	"brainstormed": true,
	"dispatched":   true,
	"verified":     true,
	"refuted":      true,
	"deferred":     true,
}

// Hypothesis records one structured brainstorming weakspot hypothesis linked to
// a surface layer, defensive KB citations, and optional assets/intent.
type Hypothesis struct {
	ID            int64     `json:"id"`
	TaskID        int64     `json:"task_id"`
	Title         string    `json:"title"`
	SurfaceLayer  string    `json:"surface_layer"` // dns | firewall | db | process | files
	WeakspotClass string    `json:"weakspot_class"`
	Rationale     string    `json:"rationale"`
	PriorityScore float64   `json:"priority_score"`
	Confidence    string    `json:"confidence"` // inferred | observed | verified | refuted
	Status        string    `json:"status"`     // brainstormed | dispatched | verified | refuted | deferred
	EvidenceIDs   []int64   `json:"evidence_ids,omitempty"`
	AssetIDs      []int64   `json:"asset_ids,omitempty"`
	IntentID      *int64    `json:"intent_id,omitempty"`
	KBRefs        []string  `json:"kb_refs,omitempty"`
	CreatedBy     string    `json:"created_by"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// NormalizeSurfaceLayer normalizes free-text layer labels into one of the 5 canonical keys.
func NormalizeSurfaceLayer(raw string) (string, bool) {
	k := strings.ToLower(strings.TrimSpace(raw))
	switch k {
	case "dns", "domain", "email":
		return "dns", true
	case "firewall", "waf", "edge", "cdn", "tls", "headers":
		return "firewall", true
	case "db", "database", "sql", "cache", "datastore":
		return "db", true
	case "process", "runtime", "service", "api", "app", "web", "server":
		return "process", true
	case "files", "file", "storage", "bucket", "config", "secrets", "iac", "sbom":
		return "files", true
	default:
		return "", false
	}
}

// ScoreHypothesisPriority deterministically scores a defensive hypothesis from 0–100
// using layer impact, exposure, asset criticality, KEV/EPSS signals, policy severity,
// and evidence confidence — avoiding ungrounded LLM estimates.
func ScoreHypothesisPriority(layer, exposure, criticality string, isKEV bool, epss float64, confidence, policySeverity string) float64 {
	score := 25.0

	switch strings.ToLower(strings.TrimSpace(layer)) {
	case "db":
		score += 18
	case "files":
		score += 15
	case "process":
		score += 14
	case "firewall":
		score += 12
	case "dns":
		score += 9
	default:
		score += 6
	}

	switch strings.ToLower(strings.TrimSpace(exposure)) {
	case "external", "internet", "public":
		score += 15
	case "dmz", "edge":
		score += 10
	case "internal":
		score += 5
	case "isolated":
		score += 1
	default:
		score += 6
	}

	switch strings.ToLower(strings.TrimSpace(criticality)) {
	case "critical":
		score += 15
	case "high":
		score += 10
	case "medium":
		score += 6
	case "low":
		score += 2
	default:
		score += 5
	}

	switch strings.ToLower(strings.TrimSpace(policySeverity)) {
	case "critical":
		score += 14
	case "high":
		score += 10
	case "medium":
		score += 6
	case "low":
		score += 2
	}

	if isKEV {
		score += 20
	}
	if epss > 0 {
		if epss > 1 {
			epss = 1
		}
		score += epss * 12
	}

	switch strings.ToLower(strings.TrimSpace(confidence)) {
	case "verified":
		score += 8
	case "observed":
		score += 4
	case "refuted":
		score = 5
	}

	if score > 100 {
		score = 100
	}
	if score < 0 {
		score = 0
	}
	return math.Round(score*10) / 10
}

func marshalJSONArray[T any](items []T) string {
	if len(items) == 0 {
		return "[]"
	}
	b, err := json.Marshal(items)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func unmarshalInt64Slice(raw string) []int64 {
	var out []int64
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	if out == nil {
		out = []int64{}
	}
	return out
}

func unmarshalStringSlice(raw string) []string {
	var out []string
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	if out == nil {
		out = []string{}
	}
	return out
}

// CreateHypothesis validates, secret-redacts, and stores a planning hypothesis.
func (s *Store) CreateHypothesis(ctx context.Context, h Hypothesis) (Hypothesis, error) {
	if h.TaskID <= 0 {
		return Hypothesis{}, errors.New("task_id must be positive")
	}
	h.Title = strings.TrimSpace(guard.RedactSecrets(h.Title))
	if h.Title == "" {
		return Hypothesis{}, errors.New("title is required")
	}
	layer, ok := NormalizeSurfaceLayer(h.SurfaceLayer)
	if !ok {
		return Hypothesis{}, fmt.Errorf("invalid surface_layer %q (expected dns, firewall, db, process, or files)", h.SurfaceLayer)
	}
	h.SurfaceLayer = layer
	h.WeakspotClass = strings.TrimSpace(guard.RedactSecrets(h.WeakspotClass))
	h.Rationale = strings.TrimSpace(guard.RedactSecrets(h.Rationale))

	conf := strings.ToLower(strings.TrimSpace(h.Confidence))
	if conf == "" {
		conf = "inferred"
	}
	if !validHypothesisConfidence[conf] {
		return Hypothesis{}, fmt.Errorf("invalid confidence %q", h.Confidence)
	}
	h.Confidence = conf

	status := strings.ToLower(strings.TrimSpace(h.Status))
	if status == "" {
		status = "brainstormed"
	}
	if !validHypothesisStatus[status] {
		return Hypothesis{}, fmt.Errorf("invalid status %q", h.Status)
	}
	h.Status = status

	if h.PriorityScore <= 0 {
		h.PriorityScore = ScoreHypothesisPriority(h.SurfaceLayer, "", "", false, 0, h.Confidence, "")
	} else if h.PriorityScore > 100 {
		h.PriorityScore = 100
	}
	if strings.TrimSpace(h.CreatedBy) == "" {
		h.CreatedBy = "planner"
	}
	if h.EvidenceIDs == nil {
		h.EvidenceIDs = []int64{}
	}
	if h.AssetIDs == nil {
		h.AssetIDs = []int64{}
	}
	if h.KBRefs == nil {
		h.KBRefs = []string{}
	}

	err := s.DB.QueryRowContext(ctx, `
		INSERT INTO planning_hypotheses (
			task_id, title, surface_layer, weakspot_class, rationale,
			priority_score, confidence, status, evidence_ids, asset_ids,
			intent_id, kb_refs, created_by
		) VALUES (
			$1,$2,$3,$4,$5,$6,$7,$8,
			ARRAY(SELECT jsonb_array_elements_text($9::jsonb)::bigint),
			ARRAY(SELECT jsonb_array_elements_text($10::jsonb)::bigint),
			$11,
			ARRAY(SELECT jsonb_array_elements_text($12::jsonb)),
			$13
		)
		RETURNING id, created_at, updated_at
	`,
		h.TaskID, h.Title, h.SurfaceLayer, h.WeakspotClass, h.Rationale,
		h.PriorityScore, h.Confidence, h.Status,
		marshalJSONArray(h.EvidenceIDs), marshalJSONArray(h.AssetIDs), h.IntentID,
		marshalJSONArray(h.KBRefs), h.CreatedBy,
	).Scan(&h.ID, &h.CreatedAt, &h.UpdatedAt)
	return h, err
}

// ListHypotheses returns task hypotheses ordered by priority_score descending.
func (s *Store) ListHypotheses(ctx context.Context, taskID int64, status string, limit int) ([]Hypothesis, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.DB.QueryContext(ctx, `
		SELECT id, task_id, title, surface_layer, weakspot_class, rationale,
		       priority_score, confidence, status,
		       array_to_json(evidence_ids)::text, array_to_json(asset_ids)::text,
		       intent_id, array_to_json(kb_refs)::text, created_by, created_at, updated_at
		FROM planning_hypotheses
		WHERE task_id = $1 AND ($2 = '' OR status = $2)
		ORDER BY priority_score DESC, id DESC
		LIMIT $3
	`, taskID, strings.ToLower(strings.TrimSpace(status)), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Hypothesis
	for rows.Next() {
		var h Hypothesis
		var evRaw, asRaw, kbRaw string
		if err := rows.Scan(
			&h.ID, &h.TaskID, &h.Title, &h.SurfaceLayer, &h.WeakspotClass, &h.Rationale,
			&h.PriorityScore, &h.Confidence, &h.Status, &evRaw, &asRaw,
			&h.IntentID, &kbRaw, &h.CreatedBy, &h.CreatedAt, &h.UpdatedAt,
		); err != nil {
			return nil, err
		}
		h.EvidenceIDs = unmarshalInt64Slice(evRaw)
		h.AssetIDs = unmarshalInt64Slice(asRaw)
		h.KBRefs = unmarshalStringSlice(kbRaw)
		out = append(out, h)
	}
	return out, rows.Err()
}

// UpdateHypothesisStatus updates a hypothesis's review status, confidence, or linked intent.
func (s *Store) UpdateHypothesisStatus(ctx context.Context, taskID, id int64, status, confidence string, intentID *int64) (Hypothesis, error) {
	status = strings.ToLower(strings.TrimSpace(status))
	if status != "" && !validHypothesisStatus[status] {
		return Hypothesis{}, fmt.Errorf("invalid status %q", status)
	}
	confidence = strings.ToLower(strings.TrimSpace(confidence))
	if confidence != "" && !validHypothesisConfidence[confidence] {
		return Hypothesis{}, fmt.Errorf("invalid confidence %q", confidence)
	}
	var h Hypothesis
	var evRaw, asRaw, kbRaw string
	err := s.DB.QueryRowContext(ctx, `
		UPDATE planning_hypotheses
		SET status = CASE WHEN $3 = '' THEN status ELSE $3 END,
		    confidence = CASE WHEN $4 = '' THEN confidence ELSE $4 END,
		    intent_id = COALESCE($5, intent_id),
		    updated_at = now()
		WHERE task_id = $1 AND id = $2
		RETURNING id, task_id, title, surface_layer, weakspot_class, rationale,
		          priority_score, confidence, status,
		          array_to_json(evidence_ids)::text, array_to_json(asset_ids)::text,
		          intent_id, array_to_json(kb_refs)::text, created_by, created_at, updated_at
	`, taskID, id, status, confidence, intentID).Scan(
		&h.ID, &h.TaskID, &h.Title, &h.SurfaceLayer, &h.WeakspotClass, &h.Rationale,
		&h.PriorityScore, &h.Confidence, &h.Status, &evRaw, &asRaw,
		&h.IntentID, &kbRaw, &h.CreatedBy, &h.CreatedAt, &h.UpdatedAt,
	)
	if err != nil {
		return Hypothesis{}, fmt.Errorf("update hypothesis %d: %w", id, err)
	}
	h.EvidenceIDs = unmarshalInt64Slice(evRaw)
	h.AssetIDs = unmarshalInt64Slice(asRaw)
	h.KBRefs = unmarshalStringSlice(kbRaw)
	return h, nil
}
