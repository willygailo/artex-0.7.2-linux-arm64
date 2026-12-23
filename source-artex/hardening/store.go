package hardening

import (
	"context"
	"encoding/json"

	"github.com/Autumn-27/artex/db"
)

// Store wraps *db.DB for historical 10-domain posture snapshots.
type Store struct {
	DB *db.DB
}

func NewStore(pg *db.DB) *Store { return &Store{DB: pg} }

// InsertSnapshot stores a point-in-time 10-domain posture snapshot.
func (s *Store) InsertSnapshot(ctx context.Context, snap Snapshot) (Snapshot, error) {
	raw, err := json.Marshal(snap.Domains)
	if err != nil {
		return Snapshot{}, err
	}
	err = s.DB.QueryRowContext(ctx, `
		INSERT INTO hardening_snapshots (task_id, score, domains)
		VALUES ($1, $2, $3::jsonb)
		RETURNING id, created_at
	`, snap.TaskID, snap.Score, string(raw)).Scan(&snap.ID, &snap.CreatedAt)
	return snap, err
}

// ListSnapshots returns recent posture snapshots newest-first.
func (s *Store) ListSnapshots(ctx context.Context, taskID *int64, limit int) ([]Snapshot, error) {
	if limit <= 0 || limit > 50 {
		limit = 10
	}
	rows, err := s.DB.QueryContext(ctx, `
		SELECT id, task_id, score, domains, created_at
		FROM hardening_snapshots
		WHERE ($1::bigint IS NULL OR task_id = $1)
		ORDER BY created_at DESC, id DESC
		LIMIT $2
	`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Snapshot
	for rows.Next() {
		var snap Snapshot
		var raw []byte
		if err := rows.Scan(&snap.ID, &snap.TaskID, &snap.Score, &raw, &snap.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(raw, &snap.Domains)
		out = append(out, snap)
	}
	return out, rows.Err()
}
