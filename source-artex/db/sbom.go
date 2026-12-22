package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// SBOMDocument records one ingested CycloneDX or SPDX SBOM artifact.
type SBOMDocument struct {
	ID             int64           `json:"id"`
	TaskID         *int64          `json:"task_id,omitempty"`
	AssetID        *int64          `json:"asset_id,omitempty"`
	Name           string          `json:"name"`
	Format         string          `json:"format"`
	SpecVersion    string          `json:"spec_version,omitempty"`
	ComponentCount int             `json:"component_count"`
	SHA256         string          `json:"sha256"`
	Metadata       json.RawMessage `json:"metadata,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
}

// AssetComponent represents one software/library/OS/container/firmware component.
type AssetComponent struct {
	ID        int64     `json:"id"`
	SBOMID    *int64    `json:"sbom_id,omitempty"`
	TaskID    *int64    `json:"task_id,omitempty"`
	AssetID   *int64    `json:"asset_id,omitempty"`
	Ecosystem string    `json:"ecosystem"`
	Name      string    `json:"name"`
	Version   string    `json:"version"`
	PURL      string    `json:"purl,omitempty"`
	CPE       string    `json:"cpe,omitempty"`
	PkgType   string    `json:"pkg_type,omitempty"`
	License   string    `json:"license,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// SBOMDiffEntry describes one added, removed, or version-changed component.
type SBOMDiffEntry struct {
	Key        string `json:"key"`
	Name       string `json:"name"`
	Ecosystem  string `json:"ecosystem"`
	OldVersion string `json:"old_version,omitempty"`
	NewVersion string `json:"new_version,omitempty"`
	Change     string `json:"change"` // added | removed | updated
}

// SBOMDiff summarizes changes between two SBOM snapshots.
type SBOMDiff struct {
	BaseID   int64           `json:"base_id"`
	TargetID int64           `json:"target_id"`
	Added    int             `json:"added"`
	Removed  int             `json:"removed"`
	Updated  int             `json:"updated"`
	Entries  []SBOMDiffEntry `json:"entries"`
}

// SaveSBOMWithComponents stores an SBOM document and all its components atomically.
func (d *DB) SaveSBOMWithComponents(doc SBOMDocument, rawBytes []byte, comps []AssetComponent) (*SBOMDocument, error) {
	if d == nil {
		return nil, fmt.Errorf("db unavailable")
	}
	if strings.TrimSpace(doc.Name) == "" {
		return nil, fmt.Errorf("sbom name is required")
	}
	if doc.SHA256 == "" && len(rawBytes) > 0 {
		sum := sha256.Sum256(rawBytes)
		doc.SHA256 = hex.EncodeToString(sum[:])
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	meta := normJSON(doc.Metadata, "{}")
	var out SBOMDocument
	var metaOut []byte
	err = tx.QueryRow(`
INSERT INTO sbom_documents(task_id, asset_id, name, format, spec_version, component_count, sha256, metadata)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb)
RETURNING id, task_id, asset_id, name, format, spec_version, component_count, sha256, metadata, created_at`,
		doc.TaskID, doc.AssetID, strings.TrimSpace(doc.Name), strings.TrimSpace(doc.Format),
		strings.TrimSpace(doc.SpecVersion), len(comps), doc.SHA256, meta,
	).Scan(&out.ID, &out.TaskID, &out.AssetID, &out.Name, &out.Format,
		&out.SpecVersion, &out.ComponentCount, &out.SHA256, &metaOut, &out.CreatedAt)
	if err != nil {
		return nil, err
	}
	out.Metadata = json.RawMessage(metaOut)

	for _, c := range comps {
		if strings.TrimSpace(c.Name) == "" {
			continue
		}
		if _, err := tx.Exec(`
INSERT INTO asset_components(sbom_id, task_id, asset_id, ecosystem, name, version, purl, cpe, pkg_type, license)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
			out.ID, doc.TaskID, doc.AssetID,
			strings.ToLower(strings.TrimSpace(c.Ecosystem)),
			strings.TrimSpace(c.Name), strings.TrimSpace(c.Version),
			strings.TrimSpace(c.PURL), strings.TrimSpace(c.CPE),
			strings.TrimSpace(c.PkgType), strings.TrimSpace(c.License),
		); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListSBOMDocuments lists ingested SBOMs (newest first).
func (d *DB) ListSBOMDocuments(taskID int64) ([]SBOMDocument, error) {
	if d == nil {
		return []SBOMDocument{}, nil
	}
	rows, err := d.Query(`
SELECT id, task_id, asset_id, name, format, spec_version, component_count, sha256, metadata, created_at
FROM sbom_documents
WHERE ($1 <= 0 OR task_id = $1)
ORDER BY id DESC LIMIT 100`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]SBOMDocument, 0)
	for rows.Next() {
		var doc SBOMDocument
		var meta []byte
		if err := rows.Scan(&doc.ID, &doc.TaskID, &doc.AssetID, &doc.Name, &doc.Format,
			&doc.SpecVersion, &doc.ComponentCount, &doc.SHA256, &meta, &doc.CreatedAt); err != nil {
			return nil, err
		}
		doc.Metadata = json.RawMessage(meta)
		out = append(out, doc)
	}
	return out, rows.Err()
}

// ListAssetComponents lists components for an SBOM with optional filters.
func (d *DB) ListAssetComponents(sbomID int64, ecosystem, pkgType, query string, limit int) ([]AssetComponent, error) {
	if d == nil {
		return []AssetComponent{}, nil
	}
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	var conds []string
	var args []any
	if sbomID > 0 {
		args = append(args, sbomID)
		conds = append(conds, fmt.Sprintf("sbom_id = $%d", len(args)))
	}
	if eco := strings.TrimSpace(ecosystem); eco != "" {
		args = append(args, eco)
		conds = append(conds, fmt.Sprintf("LOWER(ecosystem) = LOWER($%d)", len(args)))
	}
	if pt := strings.TrimSpace(pkgType); pt != "" {
		args = append(args, pt)
		conds = append(conds, fmt.Sprintf("LOWER(pkg_type) = LOWER($%d)", len(args)))
	}
	if q := strings.TrimSpace(query); q != "" {
		esc := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(q)
		args = append(args, "%"+esc+"%")
		ph := fmt.Sprintf("$%d", len(args))
		conds = append(conds, fmt.Sprintf(`(name ILIKE %s ESCAPE '\' OR purl ILIKE %s ESCAPE '\' OR cpe ILIKE %s ESCAPE '\')`, ph, ph, ph))
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	args = append(args, limit)
	rows, err := d.Query(`
SELECT id, sbom_id, task_id, asset_id, ecosystem, name, version, purl, cpe, pkg_type, license, created_at
FROM asset_components`+where+fmt.Sprintf(` ORDER BY ecosystem ASC, name ASC, version ASC LIMIT $%d`, len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]AssetComponent, 0)
	for rows.Next() {
		var c AssetComponent
		var sid, tid, aid sql.NullInt64
		if err := rows.Scan(&c.ID, &sid, &tid, &aid, &c.Ecosystem, &c.Name, &c.Version,
			&c.PURL, &c.CPE, &c.PkgType, &c.License, &c.CreatedAt); err != nil {
			return nil, err
		}
		if sid.Valid {
			v := sid.Int64
			c.SBOMID = &v
		}
		if tid.Valid {
			v := tid.Int64
			c.TaskID = &v
		}
		if aid.Valid {
			v := aid.Int64
			c.AssetID = &v
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func componentKey(c AssetComponent) string {
	return strings.ToLower(strings.TrimSpace(c.Ecosystem)) + ":" + strings.ToLower(strings.TrimSpace(c.Name))
}

// DiffSBOMDocuments computes added, removed, and version-updated components between two SBOMs.
func (d *DB) DiffSBOMDocuments(baseID, targetID int64) (*SBOMDiff, error) {
	baseComps, err := d.ListAssetComponents(baseID, "", "", "", 1000)
	if err != nil {
		return nil, err
	}
	targetComps, err := d.ListAssetComponents(targetID, "", "", "", 1000)
	if err != nil {
		return nil, err
	}
	baseMap := map[string]AssetComponent{}
	for _, c := range baseComps {
		baseMap[componentKey(c)] = c
	}
	targetMap := map[string]AssetComponent{}
	for _, c := range targetComps {
		targetMap[componentKey(c)] = c
	}
	diff := &SBOMDiff{BaseID: baseID, TargetID: targetID, Entries: []SBOMDiffEntry{}}
	for k, tc := range targetMap {
		bc, exists := baseMap[k]
		if !exists {
			diff.Added++
			diff.Entries = append(diff.Entries, SBOMDiffEntry{
				Key: k, Name: tc.Name, Ecosystem: tc.Ecosystem, NewVersion: tc.Version, Change: "added",
			})
		} else if bc.Version != tc.Version {
			diff.Updated++
			diff.Entries = append(diff.Entries, SBOMDiffEntry{
				Key: k, Name: tc.Name, Ecosystem: tc.Ecosystem, OldVersion: bc.Version, NewVersion: tc.Version, Change: "updated",
			})
		}
	}
	for k, bc := range baseMap {
		if _, exists := targetMap[k]; !exists {
			diff.Removed++
			diff.Entries = append(diff.Entries, SBOMDiffEntry{
				Key: k, Name: bc.Name, Ecosystem: bc.Ecosystem, OldVersion: bc.Version, Change: "removed",
			})
		}
	}
	return diff, nil
}
