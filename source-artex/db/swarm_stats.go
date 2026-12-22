package db

// SwarmRoleQueueRow aggregates intent counts per Swarm specialist role and wave directly in PostgreSQL,
// avoiding the legacy Nodes(2000) cap on large enterprise explorations.
type SwarmRoleQueueRow struct {
	Role   string
	Wave   int
	State  string
	Count  int
}

// SwarmQueueStats returns grouped intent counts by (role, wave, state) for this exploration.
func (s *ExplorationStore) SwarmQueueStats() ([]SwarmRoleQueueRow, error) {
	if s == nil || s.db == nil || s.expID <= 0 {
		return nil, nil
	}
	rows, err := s.db.Query(`
SELECT
    COALESCE(NULLIF(LOWER(REPLACE(payload->>'role', '-', '_')), ''), 'worker') AS role,
    CASE WHEN COALESCE(payload->>'wave', '') ~ '^[0-6]$' THEN (payload->>'wave')::int ELSE 0 END AS wave,
    state,
    COUNT(*)::int
FROM exploration_nodes
WHERE exploration_id = $1 AND kind = 'intent'
GROUP BY 1, 2, 3`, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SwarmRoleQueueRow
	for rows.Next() {
		var r SwarmRoleQueueRow
		if err := rows.Scan(&r.Role, &r.Wave, &r.State, &r.Count); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListUnverifiedHighFindings returns critical/high, KEV, or Autumn P0/P1 findings in taskID that have not yet been verified.
func (d *DB) ListUnverifiedHighFindings(taskID int64) ([]*DBFinding, error) {
	if d == nil || taskID <= 0 {
		return nil, nil
	}
	rows, err := d.Query(`
		SELECT `+findingSelectCols+`
		FROM findings f
		LEFT JOIN tasks t ON f.task_id = t.id
		WHERE f.task_id = $1
		  AND (LOWER(f.severity) IN ('critical', 'high') OR f.is_kev = true OR f.autumn_priority_tier IN ('P0', 'P1'))
		  AND COALESCE(NULLIF(f.verification_state, ''), 'unverified') = 'unverified'
		ORDER BY f.is_kev DESC, f.autumn_risk_score DESC, f.id DESC
		LIMIT 20`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanFindings(rows)
}
