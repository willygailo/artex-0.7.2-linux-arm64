package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// CVEIntelRecord represents a normalized multi-source CVE entry cached in PostgreSQL.
type CVEIntelRecord struct {
	CVEID          string          `json:"cve_id"`
	State          string          `json:"state"`
	Title          string          `json:"title"`
	Description    string          `json:"description"`
	CWEIDs         []string        `json:"cwe_ids"`
	CPEURIs        []string        `json:"cpe_uris"`
	Ecosystems     []string        `json:"ecosystems"`
	CVSSV31Vector  string          `json:"cvss_v31_vector"`
	CVSSV31Score   float64         `json:"cvss_v31_score"`
	CVSSV4Vector   string          `json:"cvss_v4_vector"`
	CVSSV4Score    float64         `json:"cvss_v4_score"`
	EPSSScore      float64         `json:"epss_score"`
	EPSSPercentile float64         `json:"epss_percentile"`
	IsKEV          bool            `json:"is_kev"`
	KEVDateAdded   *time.Time      `json:"kev_date_added,omitempty"`
	KEVDueDate     *time.Time      `json:"kev_due_date,omitempty"`
	KEVRansomware  string          `json:"kev_ransomware,omitempty"`
	KEVAction      string          `json:"kev_action,omitempty"`
	AffectedRanges json.RawMessage `json:"affected_ranges"`
	FixedVersions  json.RawMessage `json:"fixed_versions"`
	References     json.RawMessage `json:"references"`
	Sources        []string        `json:"sources"`
	PublishedAt    *time.Time      `json:"published_at,omitempty"`
	ModifiedAt     *time.Time      `json:"modified_at,omitempty"`
	RawMeta        json.RawMessage `json:"raw_meta,omitempty"`
	FetchedAt      time.Time       `json:"fetched_at"`
	ExpiresAt      time.Time       `json:"expires_at"`
}

// CVESyncRun tracks feed synchronization runs for auditability.
type CVESyncRun struct {
	ID          int64      `json:"id"`
	Source      string     `json:"source"`
	Status      string     `json:"status"`
	ItemsSynced int        `json:"items_synced"`
	Error       string     `json:"error,omitempty"`
	ETag        string     `json:"etag,omitempty"`
	StartedAt   time.Time  `json:"started_at"`
	FinishedAt  *time.Time `json:"finished_at,omitempty"`
}

// FindingCVELink links a finding to a normalized cve_intel row.
type FindingCVELink struct {
	FindingID       int64     `json:"finding_id"`
	CVEID           string    `json:"cve_id"`
	AffectedVersion string    `json:"affected_version,omitempty"`
	FixedVersion    string    `json:"fixed_version,omitempty"`
	MatchSource     string    `json:"match_source,omitempty"`
	IsPrimary       bool      `json:"is_primary,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
}

// DuplicateCVEGroup identifies CVEs mapped to multiple findings in the same task.
type DuplicateCVEGroup struct {
	CVEID      string  `json:"cve_id"`
	Count      int     `json:"count"`
	FindingIDs []int64 `json:"finding_ids"`
}

// VulnPostureStats aggregates dashboard KPIs (feature 84).
type VulnPostureStats struct {
	TotalFindings     int            `json:"total_findings"`
	TotalCVEsCached   int            `json:"total_cves_cached"`
	TotalKEVCached    int            `json:"total_kev_cached"`
	KEVFindings       int            `json:"kev_findings"`
	EPSSHighCount     int            `json:"epss_high_count"`
	CVSSV4Count       int            `json:"cvss_v4_count"`
	CVSSV31Count      int            `json:"cvss_v31_count"`
	ZeroDayCount      int            `json:"zero_day_count"`
	SLAOverdueCount   int            `json:"sla_overdue_count"`
	PatchAvailable    int            `json:"patch_available_count"`
	AutumnTiers       map[string]int `json:"autumn_tiers"`
	ByEcosystem       map[string]int `json:"by_ecosystem"`
	RemediationStates map[string]int `json:"remediation_states"`
	AvgAutumnScore    float64        `json:"avg_autumn_score"`
	TopCVEs           []TopCVEEntry  `json:"top_cves"`
}

// TopCVEEntry summarizes a high-priority CVE across findings.
type TopCVEEntry struct {
	CVEID          string  `json:"cve_id"`
	Title          string  `json:"title,omitempty"`
	IsKEV          bool    `json:"is_kev"`
	CVSSV4Score    float64 `json:"cvss_v4_score,omitempty"`
	CVSSV31Score   float64 `json:"cvss_v31_score,omitempty"`
	EPSSScore      float64 `json:"epss_score,omitempty"`
	FindingCount   int     `json:"finding_count"`
	MaxAutumnScore float64 `json:"max_autumn_score,omitempty"`
}

func normJSON(raw json.RawMessage, fallback string) string {
	if len(raw) == 0 {
		return fallback
	}
	if !json.Valid(raw) {
		return fallback
	}
	return string(raw)
}

func uniqueUpperStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		k := strings.ToUpper(s)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, s)
	}
	return out
}

// UpsertCVEIntel merges/inserts one CVE record into cve_intel without discarding
// previously enriched fields from complementary sources.
func (d *DB) UpsertCVEIntel(r CVEIntelRecord) error {
	if d == nil {
		return fmt.Errorf("db unavailable")
	}
	id := strings.ToUpper(strings.TrimSpace(r.CVEID))
	if id == "" {
		return fmt.Errorf("cve_id is required")
	}
	if r.State == "" {
		r.State = "PUBLISHED"
	}
	if r.ExpiresAt.IsZero() {
		r.ExpiresAt = time.Now().UTC().Add(24 * time.Hour)
	}
	cwe := uniqueUpperStrings(r.CWEIDs)
	cpes := uniqueUpperStrings(r.CPEURIs)
	ecos := uniqueUpperStrings(r.Ecosystems)
	srcs := uniqueUpperStrings(r.Sources)
	slices.Sort(srcs)

	_, err := d.Exec(`
INSERT INTO cve_intel(
    cve_id, state, title, description, cwe_ids, cpe_uris, ecosystems,
    cvss_v31_vector, cvss_v31_score, cvss_v4_vector, cvss_v4_score,
    epss_score, epss_percentile, is_kev, kev_date_added, kev_due_date,
    kev_ransomware, kev_action, affected_ranges, fixed_versions, references_json,
    sources, published_at, modified_at, raw_meta, fetched_at, expires_at
) VALUES (
    $1,$2,$3,$4,$5::text[],$6::text[],$7::text[],
    $8,$9,$10,$11,
    $12,$13,$14,$15,$16,
    $17,$18,$19::jsonb,$20::jsonb,$21::jsonb,
    $22::text[],$23,$24,$25::jsonb,now(),$26
)
ON CONFLICT (cve_id) DO UPDATE SET
    state           = COALESCE(NULLIF(EXCLUDED.state,''), cve_intel.state),
    title           = CASE WHEN EXCLUDED.title <> '' THEN EXCLUDED.title ELSE cve_intel.title END,
    description     = CASE WHEN length(EXCLUDED.description) >= length(cve_intel.description) THEN EXCLUDED.description ELSE cve_intel.description END,
    cwe_ids         = (SELECT ARRAY(SELECT DISTINCT x FROM unnest(cve_intel.cwe_ids || EXCLUDED.cwe_ids) x WHERE x <> '' ORDER BY x)),
    cpe_uris        = (SELECT ARRAY(SELECT DISTINCT x FROM unnest(cve_intel.cpe_uris || EXCLUDED.cpe_uris) x WHERE x <> '' ORDER BY x)),
    ecosystems      = (SELECT ARRAY(SELECT DISTINCT x FROM unnest(cve_intel.ecosystems || EXCLUDED.ecosystems) x WHERE x <> '' ORDER BY x)),
    cvss_v31_vector = CASE WHEN EXCLUDED.cvss_v31_vector <> '' THEN EXCLUDED.cvss_v31_vector ELSE cve_intel.cvss_v31_vector END,
    cvss_v31_score  = CASE WHEN EXCLUDED.cvss_v31_score > 0 THEN EXCLUDED.cvss_v31_score ELSE cve_intel.cvss_v31_score END,
    cvss_v4_vector  = CASE WHEN EXCLUDED.cvss_v4_vector <> '' THEN EXCLUDED.cvss_v4_vector ELSE cve_intel.cvss_v4_vector END,
    cvss_v4_score   = CASE WHEN EXCLUDED.cvss_v4_score > 0 THEN EXCLUDED.cvss_v4_score ELSE cve_intel.cvss_v4_score END,
    epss_score      = CASE WHEN EXCLUDED.epss_score > 0 THEN EXCLUDED.epss_score ELSE cve_intel.epss_score END,
    epss_percentile = CASE WHEN EXCLUDED.epss_percentile > 0 THEN EXCLUDED.epss_percentile ELSE cve_intel.epss_percentile END,
    is_kev          = cve_intel.is_kev OR EXCLUDED.is_kev,
    kev_date_added  = COALESCE(EXCLUDED.kev_date_added, cve_intel.kev_date_added),
    kev_due_date    = COALESCE(EXCLUDED.kev_due_date, cve_intel.kev_due_date),
    kev_ransomware  = CASE WHEN EXCLUDED.kev_ransomware <> '' THEN EXCLUDED.kev_ransomware ELSE cve_intel.kev_ransomware END,
    kev_action      = CASE WHEN EXCLUDED.kev_action <> '' THEN EXCLUDED.kev_action ELSE cve_intel.kev_action END,
    affected_ranges = CASE WHEN EXCLUDED.affected_ranges::text <> '[]' THEN EXCLUDED.affected_ranges ELSE cve_intel.affected_ranges END,
    fixed_versions  = CASE WHEN EXCLUDED.fixed_versions::text <> '[]' THEN EXCLUDED.fixed_versions ELSE cve_intel.fixed_versions END,
    references_json = CASE WHEN EXCLUDED.references_json::text <> '[]' THEN EXCLUDED.references_json ELSE cve_intel.references_json END,
    sources         = (SELECT ARRAY(SELECT DISTINCT x FROM unnest(cve_intel.sources || EXCLUDED.sources) x WHERE x <> '' ORDER BY x)),
    published_at    = COALESCE(EXCLUDED.published_at, cve_intel.published_at),
    modified_at     = COALESCE(EXCLUDED.modified_at, cve_intel.modified_at),
    raw_meta        = cve_intel.raw_meta || EXCLUDED.raw_meta,
    fetched_at      = now(),
    expires_at      = GREATEST(cve_intel.expires_at, EXCLUDED.expires_at)`,
		id, r.State, r.Title, r.Description, marshalStringArray(cwe), marshalStringArray(cpes), marshalStringArray(ecos),
		r.CVSSV31Vector, r.CVSSV31Score, r.CVSSV4Vector, r.CVSSV4Score,
		r.EPSSScore, r.EPSSPercentile, r.IsKEV, r.KEVDateAdded, r.KEVDueDate,
		r.KEVRansomware, r.KEVAction,
		normJSON(r.AffectedRanges, "[]"), normJSON(r.FixedVersions, "[]"), normJSON(r.References, "[]"),
		marshalStringArray(srcs), r.PublishedAt, r.ModifiedAt, normJSON(r.RawMeta, "{}"), r.ExpiresAt,
	)
	return err
}

func scanCVEIntelRow(scan func(...any) error) (*CVEIntelRecord, error) {
	var r CVEIntelRecord
	var kevAdded, kevDue, pubAt, modAt sql.NullTime
	var affRaw, fixRaw, refRaw, metaRaw []byte
	var cweJSON, cpeJSON, ecoJSON, srcJSON string
	if err := scan(
		&r.CVEID, &r.State, &r.Title, &r.Description, &cweJSON, &cpeJSON, &ecoJSON,
		&r.CVSSV31Vector, &r.CVSSV31Score, &r.CVSSV4Vector, &r.CVSSV4Score,
		&r.EPSSScore, &r.EPSSPercentile, &r.IsKEV, &kevAdded, &kevDue,
		&r.KEVRansomware, &r.KEVAction, &affRaw, &fixRaw, &refRaw,
		&srcJSON, &pubAt, &modAt, &metaRaw, &r.FetchedAt, &r.ExpiresAt,
	); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(cweJSON), &r.CWEIDs)
	_ = json.Unmarshal([]byte(cpeJSON), &r.CPEURIs)
	_ = json.Unmarshal([]byte(ecoJSON), &r.Ecosystems)
	_ = json.Unmarshal([]byte(srcJSON), &r.Sources)
	if kevAdded.Valid {
		t := kevAdded.Time
		r.KEVDateAdded = &t
	}
	if kevDue.Valid {
		t := kevDue.Time
		r.KEVDueDate = &t
	}
	if pubAt.Valid {
		t := pubAt.Time
		r.PublishedAt = &t
	}
	if modAt.Valid {
		t := modAt.Time
		r.ModifiedAt = &t
	}
	r.AffectedRanges = json.RawMessage(affRaw)
	r.FixedVersions = json.RawMessage(fixRaw)
	r.References = json.RawMessage(refRaw)
	r.RawMeta = json.RawMessage(metaRaw)
	if r.CWEIDs == nil {
		r.CWEIDs = []string{}
	}
	if r.CPEURIs == nil {
		r.CPEURIs = []string{}
	}
	if r.Ecosystems == nil {
		r.Ecosystems = []string{}
	}
	if r.Sources == nil {
		r.Sources = []string{}
	}
	return &r, nil
}

const cveIntelCols = `cve_id, state, title, description,
	array_to_json(COALESCE(cwe_ids, '{}'))::text, array_to_json(COALESCE(cpe_uris, '{}'))::text, array_to_json(COALESCE(ecosystems, '{}'))::text,
	cvss_v31_vector, cvss_v31_score, cvss_v4_vector, cvss_v4_score,
	epss_score, epss_percentile, is_kev, kev_date_added, kev_due_date,
	kev_ransomware, kev_action, affected_ranges, fixed_versions, references_json,
	array_to_json(COALESCE(sources, '{}'))::text, published_at, modified_at, raw_meta, fetched_at, expires_at`

// GetCVEIntel fetches one cached CVE record.
func (d *DB) GetCVEIntel(cveID string) (*CVEIntelRecord, error) {
	if d == nil {
		return nil, nil
	}
	id := strings.ToUpper(strings.TrimSpace(cveID))
	row := d.QueryRow(`SELECT `+cveIntelCols+` FROM cve_intel WHERE cve_id=$1`, id)
	r, err := scanCVEIntelRow(row.Scan)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return r, err
}

// CVEIntelFilter narrows cached CVE searches.
type CVEIntelFilter struct {
	Query     string
	Ecosystem string
	OnlyKEV   bool
	MinEPSS   float64
	MinCVSS   float64
	Limit     int
}

// SearchCVEIntel queries the local cve_intel cache.
func (d *DB) SearchCVEIntel(f CVEIntelFilter) ([]*CVEIntelRecord, error) {
	if d == nil {
		return []*CVEIntelRecord{}, nil
	}
	if f.Limit <= 0 || f.Limit > 200 {
		f.Limit = 50
	}
	var conds []string
	var args []any
	if q := strings.TrimSpace(f.Query); q != "" {
		esc := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(q)
		args = append(args, "%"+esc+"%")
		ph := fmt.Sprintf("$%d", len(args))
		conds = append(conds, fmt.Sprintf(`(cve_id ILIKE %s ESCAPE '\' OR title ILIKE %s ESCAPE '\' OR description ILIKE %s ESCAPE '\')`, ph, ph, ph))
	}
	if eco := strings.TrimSpace(f.Ecosystem); eco != "" {
		args = append(args, eco)
		conds = append(conds, fmt.Sprintf(`EXISTS (SELECT 1 FROM unnest(ecosystems) e WHERE LOWER(e)=LOWER($%d))`, len(args)))
	}
	if f.OnlyKEV {
		conds = append(conds, `is_kev = true`)
	}
	if f.MinEPSS > 0 {
		args = append(args, f.MinEPSS)
		conds = append(conds, fmt.Sprintf(`epss_score >= $%d`, len(args)))
	}
	if f.MinCVSS > 0 {
		args = append(args, f.MinCVSS)
		conds = append(conds, fmt.Sprintf(`GREATEST(cvss_v4_score, cvss_v31_score) >= $%d`, len(args)))
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	args = append(args, f.Limit)
	q := `SELECT ` + cveIntelCols + ` FROM cve_intel` + where +
		fmt.Sprintf(` ORDER BY is_kev DESC, GREATEST(cvss_v4_score, cvss_v31_score) DESC, epss_score DESC, cve_id DESC LIMIT $%d`, len(args))
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*CVEIntelRecord, 0)
	for rows.Next() {
		r, err := scanCVEIntelRow(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// StartCVESyncRun inserts a running sync log entry and returns its ID.
func (d *DB) StartCVESyncRun(source string) (int64, error) {
	var id int64
	err := d.QueryRow(`INSERT INTO cve_sync_runs(source, status) VALUES ($1, 'running') RETURNING id`, source).Scan(&id)
	return id, err
}

// FinishCVESyncRun marks a sync run completed or failed.
func (d *DB) FinishCVESyncRun(id int64, status string, items int, etag, errMsg string) error {
	_, err := d.Exec(`UPDATE cve_sync_runs SET status=$2, items_synced=$3, etag=$4, error=$5, finished_at=now() WHERE id=$1`,
		id, status, items, etag, errMsg)
	return err
}

// LatestCVESyncRuns returns the latest 20 sync runs.
func (d *DB) LatestCVESyncRuns() ([]CVESyncRun, error) {
	rows, err := d.Query(`SELECT id, source, status, items_synced, error, etag, started_at, finished_at FROM cve_sync_runs ORDER BY id DESC LIMIT 20`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]CVESyncRun, 0)
	for rows.Next() {
		var r CVESyncRun
		var fin sql.NullTime
		if err := rows.Scan(&r.ID, &r.Source, &r.Status, &r.ItemsSynced, &r.Error, &r.ETag, &r.StartedAt, &fin); err != nil {
			return nil, err
		}
		if fin.Valid {
			t := fin.Time
			r.FinishedAt = &t
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// LatestETag returns the last successful ETag recorded for source.
func (d *DB) LatestETag(source string) string {
	var etag string
	_ = d.QueryRow(`SELECT etag FROM cve_sync_runs WHERE source=$1 AND status='completed' AND etag <> '' ORDER BY id DESC LIMIT 1`, source).Scan(&etag)
	return etag
}

// LinkFindingCVE associates a finding with a cached cve_intel record.
func (d *DB) LinkFindingCVE(link FindingCVELink) error {
	id := strings.ToUpper(strings.TrimSpace(link.CVEID))
	if link.FindingID <= 0 || id == "" {
		return fmt.Errorf("finding_id and cve_id are required")
	}
	_, err := d.Exec(`
INSERT INTO finding_cves(finding_id, cve_id, affected_version, fixed_version, match_source, is_primary)
VALUES ($1,$2,$3,$4,$5,$6)
ON CONFLICT (finding_id, cve_id) DO UPDATE SET
    affected_version = CASE WHEN EXCLUDED.affected_version <> '' THEN EXCLUDED.affected_version ELSE finding_cves.affected_version END,
    fixed_version    = CASE WHEN EXCLUDED.fixed_version <> '' THEN EXCLUDED.fixed_version ELSE finding_cves.fixed_version END,
    match_source     = CASE WHEN EXCLUDED.match_source <> '' THEN EXCLUDED.match_source ELSE finding_cves.match_source END,
    is_primary       = finding_cves.is_primary OR EXCLUDED.is_primary`,
		link.FindingID, id, link.AffectedVersion, link.FixedVersion, link.MatchSource, link.IsPrimary)
	return err
}

// ListFindingCVEs lists CVE links for a finding.
func (d *DB) ListFindingCVEs(findingID int64) ([]FindingCVELink, error) {
	rows, err := d.Query(`SELECT finding_id, cve_id, affected_version, fixed_version, match_source, is_primary, created_at
		FROM finding_cves WHERE finding_id=$1 ORDER BY is_primary DESC, cve_id ASC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]FindingCVELink, 0)
	for rows.Next() {
		var l FindingCVELink
		if err := rows.Scan(&l.FindingID, &l.CVEID, &l.AffectedVersion, &l.FixedVersion, &l.MatchSource, &l.IsPrimary, &l.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// ListDuplicateCVEFindingGroups detects CVEs attached to multiple findings within the same task (feature 51).
func (d *DB) ListDuplicateCVEFindingGroups(taskID int64) ([]DuplicateCVEGroup, error) {
	rows, err := d.Query(`
SELECT fc.cve_id, COUNT(*)::int, array_to_json(ARRAY_AGG(fc.finding_id ORDER BY fc.finding_id))::text
FROM finding_cves fc
JOIN findings f ON f.id = fc.finding_id
WHERE ($1 <= 0 OR f.task_id = $1)
GROUP BY fc.cve_id
HAVING COUNT(*) > 1
ORDER BY COUNT(*) DESC, fc.cve_id ASC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]DuplicateCVEGroup, 0)
	for rows.Next() {
		var g DuplicateCVEGroup
		var idsJSON string
		if err := rows.Scan(&g.CVEID, &g.Count, &idsJSON); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(idsJSON), &g.FindingIDs)
		out = append(out, g)
	}
	return out, rows.Err()
}

// FindingCVEEnrichUpdate holds computed enrichment fields to persist onto a finding.
type FindingCVEEnrichUpdate struct {
	CVEIDs          []string
	CPEURIs         []string
	CWEID           string
	CVSSVersionUsed string
	CVSSV31Vector   string
	CVSSV31Score    float64
	CVSSV4Vector    string
	CVSSV4Score     float64
	EPSSScore       float64
	EPSSPercentile  float64
	IsKEV           bool
	KEVDueDate      *time.Time
	KEVRansomware   string
	AutumnRiskScore float64
	AutumnTier      string
	AffectedVersion string
	FixedVersion    string
	PatchAvailable  bool
	Ecosystem       string
	ZeroDayRisk     bool
	SLADueAt        *time.Time
	Severity        string
}

// UpdateFindingCVEIntel applies enriched CVE, CVSS v3.1/v4.0, EPSS, KEV & Autumn Risk fields onto findings.
func (d *DB) UpdateFindingCVEIntel(findingID int64, u FindingCVEEnrichUpdate) error {
	cves := uniqueUpperStrings(u.CVEIDs)
	cpes := uniqueUpperStrings(u.CPEURIs)
	_, err := d.Exec(`
UPDATE findings SET
    cve_ids              = (SELECT ARRAY(SELECT DISTINCT x FROM unnest(cve_ids || $2::text[]) x WHERE x <> '' ORDER BY x)),
    cpe_uris             = (SELECT ARRAY(SELECT DISTINCT x FROM unnest(cpe_uris || $3::text[]) x WHERE x <> '' ORDER BY x)),
    cwe_id               = CASE WHEN $4 <> '' AND cwe_id = '' THEN $4 ELSE cwe_id END,
    cvss_version_used    = CASE WHEN $5 <> '' THEN $5 ELSE cvss_version_used END,
    cvss_vector          = CASE WHEN $6 <> '' THEN $6 ELSE cvss_vector END,
    cvss_score           = CASE WHEN $7 > 0 THEN $7 ELSE cvss_score END,
    cvss_v4_vector       = CASE WHEN $8 <> '' THEN $8 ELSE cvss_v4_vector END,
    cvss_v4_score        = CASE WHEN $9 > 0 THEN $9 ELSE cvss_v4_score END,
    epss_score           = GREATEST(epss_score, $10),
    epss_percentile      = GREATEST(epss_percentile, $11),
    is_kev               = is_kev OR $12,
    kev_due_date         = COALESCE($13, kev_due_date),
    kev_ransomware       = CASE WHEN $14 <> '' THEN $14 ELSE kev_ransomware END,
    autumn_risk_score    = $15,
    autumn_priority_tier = $16,
    affected_version     = CASE WHEN $17 <> '' THEN $17 ELSE affected_version END,
    fixed_version        = CASE WHEN $18 <> '' THEN $18 ELSE fixed_version END,
    patch_available      = patch_available OR $19,
    ecosystem            = CASE WHEN $20 <> '' THEN $20 ELSE ecosystem END,
    zero_day_risk        = $21,
    sla_due_at           = COALESCE($22, sla_due_at),
    severity             = CASE WHEN $23 <> '' THEN $23 ELSE severity END
WHERE id = $1`,
		findingID, marshalStringArray(cves), marshalStringArray(cpes), u.CWEID, u.CVSSVersionUsed,
		u.CVSSV31Vector, u.CVSSV31Score, u.CVSSV4Vector, u.CVSSV4Score,
		u.EPSSScore, u.EPSSPercentile, u.IsKEV, u.KEVDueDate, u.KEVRansomware,
		u.AutumnRiskScore, u.AutumnTier, u.AffectedVersion, u.FixedVersion,
		u.PatchAvailable, u.Ecosystem, u.ZeroDayRisk, u.SLADueAt, u.Severity,
	)
	return err
}

// VulnPostureStats computes dashboard aggregates for CVE, KEV, EPSS, Autumn tiers,
// SLA compliance, ecosystems, and remediation progress (feature 84).
func (d *DB) VulnPostureStats(taskID int64) (*VulnPostureStats, error) {
	st := &VulnPostureStats{
		AutumnTiers:       map[string]int{"P0": 0, "P1": 0, "P2": 0, "P3": 0, "P4": 0},
		ByEcosystem:       map[string]int{},
		RemediationStates: map[string]int{},
		TopCVEs:           []TopCVEEntry{},
	}
	if d == nil {
		return st, nil
	}
	_ = d.QueryRow(`SELECT COUNT(*), COUNT(*) FILTER (WHERE is_kev) FROM cve_intel`).Scan(&st.TotalCVEsCached, &st.TotalKEVCached)
	_ = d.QueryRow(`
SELECT
    COUNT(*),
    COUNT(*) FILTER (WHERE is_kev),
    COUNT(*) FILTER (WHERE epss_score >= 0.70),
    COUNT(*) FILTER (WHERE cvss_v4_score > 0),
    COUNT(*) FILTER (WHERE cvss_score > 0),
    COUNT(*) FILTER (WHERE zero_day_risk),
    COUNT(*) FILTER (WHERE sla_due_at IS NOT NULL AND sla_due_at < now() AND status NOT IN ('fixed','resolved','false_positive','ignored','duplicate','risk_accepted')),
    COUNT(*) FILTER (WHERE patch_available),
    COALESCE(AVG(NULLIF(autumn_risk_score, 0)), 0)
FROM findings
WHERE ($1 <= 0 OR task_id = $1)`, taskID).Scan(
		&st.TotalFindings, &st.KEVFindings, &st.EPSSHighCount,
		&st.CVSSV4Count, &st.CVSSV31Count, &st.ZeroDayCount,
		&st.SLAOverdueCount, &st.PatchAvailable, &st.AvgAutumnScore,
	)

	if rows, err := d.Query(`SELECT COALESCE(NULLIF(autumn_priority_tier,''), 'P4'), COUNT(*)::int FROM findings WHERE ($1 <= 0 OR task_id=$1) GROUP BY 1`, taskID); err == nil {
		for rows.Next() {
			var tier string
			var cnt int
			if rows.Scan(&tier, &cnt) == nil {
				st.AutumnTiers[tier] += cnt
			}
		}
		rows.Close()
	}
	if rows, err := d.Query(`SELECT ecosystem, COUNT(*)::int FROM findings WHERE ecosystem <> '' AND ($1 <= 0 OR task_id=$1) GROUP BY 1 ORDER BY 2 DESC`, taskID); err == nil {
		for rows.Next() {
			var eco string
			var cnt int
			if rows.Scan(&eco, &cnt) == nil {
				st.ByEcosystem[eco] = cnt
			}
		}
		rows.Close()
	}
	if rows, err := d.Query(`
SELECT r.state, COUNT(*)::int
FROM remediation_records r
JOIN findings f ON f.id = r.finding_id
WHERE ($1 <= 0 OR f.task_id = $1)
GROUP BY 1`, taskID); err == nil {
		for rows.Next() {
			var state string
			var cnt int
			if rows.Scan(&state, &cnt) == nil {
				st.RemediationStates[state] = cnt
			}
		}
		rows.Close()
	}
	if rows, err := d.Query(`
SELECT c.cve_id, c.title, c.is_kev, c.cvss_v4_score, c.cvss_v31_score, c.epss_score,
       COUNT(fc.finding_id)::int, COALESCE(MAX(f.autumn_risk_score), 0)
FROM finding_cves fc
JOIN cve_intel c ON c.cve_id = fc.cve_id
JOIN findings f ON f.id = fc.finding_id
WHERE ($1 <= 0 OR f.task_id = $1)
GROUP BY c.cve_id, c.title, c.is_kev, c.cvss_v4_score, c.cvss_v31_score, c.epss_score
ORDER BY c.is_kev DESC, MAX(f.autumn_risk_score) DESC, c.epss_score DESC
LIMIT 10`, taskID); err == nil {
		for rows.Next() {
			var e TopCVEEntry
			if rows.Scan(&e.CVEID, &e.Title, &e.IsKEV, &e.CVSSV4Score, &e.CVSSV31Score, &e.EPSSScore, &e.FindingCount, &e.MaxAutumnScore) == nil {
				st.TopCVEs = append(st.TopCVEs, e)
			}
		}
		rows.Close()
	}
	return st, nil
}
