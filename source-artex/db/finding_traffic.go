package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Autumn-27/artex/notify"
)

var (
	ErrEvidenceConflict = errors.New("Traffic evidence has changed; please refresh and retry")
	ErrFindingNotFound  = errors.New("finding not found")
	ErrEvidenceNotFound = errors.New("traffic evidence not found")
)

// This lock covers the evidence filesystem as well as its SQL references. All
// processes sharing the database use it, including readers, exports and GC.
const findingEvidenceLockKey int64 = 7337741004

func (d *DB) WithEvidenceTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, findingEvidenceLockKey); err != nil {
		return err
	}
	if err = fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

type TrafficRef struct {
	TrafficID string `json:"traffic_id"`
	Role      string `json:"role"`
	Note      string `json:"note"`
}

func NormalizeTrafficRefs(refs []TrafficRef) ([]TrafficRef, error) {
	out := make([]TrafficRef, 0, len(refs))
	seen := map[string]bool{}
	for _, ref := range refs {
		ref.TrafficID = strings.TrimSpace(ref.TrafficID)
		if ref.TrafficID == "" {
			return nil, errors.New("traffic_id cannot be empty")
		}
		if ref.Role == "" {
			ref.Role = "supporting"
		}
		if !ValidTrafficRole(ref.Role) {
			return nil, fmt.Errorf("invalid traffic role %q", ref.Role)
		}
		if !seen[ref.TrafficID] {
			out = append(out, ref)
			seen[ref.TrafficID] = true
		}
	}
	return out, nil
}

func ValidTrafficRole(role string) bool {
	return role == "baseline" || role == "proof" || role == "verification" || role == "supporting"
}

type TrafficEvidenceSnapshot struct {
	ID              string    `json:"id"`
	SourceTrafficID string    `json:"source_traffic_id"`
	CapturedAt      int64     `json:"captured_at"`
	URL             string    `json:"url"`
	Method          string    `json:"method"`
	Status          int       `json:"status"`
	ContentType     string    `json:"content_type"`
	ReqHead         string    `json:"req_head,omitempty"`
	RespHead        string    `json:"resp_head,omitempty"`
	ReqHash         string    `json:"req_hash"`
	RespHash        string    `json:"resp_hash"`
	ReqLen          int64     `json:"req_len"`
	RespLen         int64     `json:"resp_len"`
	CreatedAt       time.Time `json:"created_at"`
}

type FindingTrafficBinding struct {
	ID         int64                   `json:"id,string"`
	FindingID  int64                   `json:"finding_id,string"`
	SnapshotID string                  `json:"snapshot_id"`
	Role       string                  `json:"role"`
	Note       string                  `json:"note"`
	Position   int                     `json:"position"`
	CreatedAt  time.Time               `json:"created_at"`
	Snapshot   TrafficEvidenceSnapshot `json:"snapshot"`
}

type FindingTraffic struct {
	FindingID     int64                   `json:"finding_id,string"`
	Version       int64                   `json:"version"`
	ReportVersion int64                   `json:"report_version"`
	Bindings      []FindingTrafficBinding `json:"bindings"`
}

type PreparedTrafficEvidence struct {
	Ref      TrafficRef
	Snapshot TrafficEvidenceSnapshot
}

// Normalize makes the snapshot's text columns safe for PostgreSQL. URL and the
// head blocks come straight off the wire, so a target answering with a non-UTF-8
// header (a GBK `Content-Disposition: filename=…`, a NUL byte) would otherwise
// abort the INSERT and roll back the whole finding — losing a confirmed finding
// over a malformed response header. Applied before hashing so the ID always
// matches the bytes that actually land in the table.
func (s TrafficEvidenceSnapshot) Normalize() TrafficEvidenceSnapshot {
	s.SourceTrafficID = utf8Clean(s.SourceTrafficID)
	s.URL = utf8Clean(s.URL)
	s.Method = utf8Clean(s.Method)
	s.ContentType = utf8Clean(s.ContentType)
	s.ReqHead = utf8Clean(s.ReqHead)
	s.RespHead = utf8Clean(s.RespHead)
	return s
}

func TrafficSnapshotID(snapshot TrafficEvidenceSnapshot) string {
	snapshot = snapshot.Normalize()
	snapshot.ID = ""
	snapshot.CreatedAt = time.Time{}
	raw, _ := json.Marshal(snapshot)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// LockTaskEvidenceTx serializes writes with archive queueing (which locks the
// same task row). Once queued, its snapshot must not acquire new evidence.
func LockTaskEvidenceTx(tx *sql.Tx, taskID int64) error {
	if taskID == 0 {
		return nil
	}
	var deleted sql.NullTime
	if err := tx.QueryRow(`SELECT deleted_at FROM tasks WHERE id=$1 FOR UPDATE`, taskID).Scan(&deleted); err != nil {
		return err
	}
	if deleted.Valid {
		return ErrTaskArchiveState
	}
	var state string
	err := tx.QueryRow(`SELECT state FROM task_archives WHERE task_id=$1`, taskID).Scan(&state)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil && state != ArchiveFailed {
		return ErrTaskArchiveState
	}
	return nil
}

func LockFindingEvidenceTx(tx *sql.Tx, findingID int64, version *int64) error {
	var taskID sql.NullInt64
	if err := tx.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, findingID).Scan(&taskID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrFindingNotFound
		}
		return err
	}
	if err := LockTaskEvidenceTx(tx, taskID.Int64); err != nil {
		return err
	}
	var current int64
	if err := tx.QueryRow(`SELECT evidence_version FROM findings WHERE id=$1 FOR UPDATE`, findingID).Scan(&current); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrFindingNotFound
		}
		return err
	}
	if version != nil && *version != current {
		return ErrEvidenceConflict
	}
	return nil
}

func InsertEvidenceSnapshotTx(tx *sql.Tx, s TrafficEvidenceSnapshot) error {
	if s.ID != TrafficSnapshotID(s) {
		return errors.New("evidence snapshot metadata hash mismatch")
	}
	// The ID was computed over the normalized form; store those same bytes.
	id := s.ID
	s = s.Normalize()
	s.ID = id
	if s.CreatedAt.IsZero() {
		s.CreatedAt = time.Now().UTC()
	}
	_, err := tx.Exec(`INSERT INTO traffic_evidence_snapshots
(id,source_traffic_id,captured_at,url,method,status,content_type,req_head,resp_head,req_hash,resp_hash,req_len,resp_len,created_at)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) ON CONFLICT(id) DO NOTHING`,
		s.ID, s.SourceTrafficID, s.CapturedAt, s.URL, s.Method, s.Status, s.ContentType, s.ReqHead, s.RespHead, s.ReqHash, s.RespHash, s.ReqLen, s.RespLen, s.CreatedAt)
	return err
}

func AddFindingTrafficTx(tx *sql.Tx, findingID int64, prepared []PreparedTrafficEvidence) error {
	var position int
	if err := tx.QueryRow(`SELECT COALESCE(MAX(position)+1,0) FROM finding_traffic_bindings WHERE finding_id=$1`, findingID).Scan(&position); err != nil {
		return err
	}
	changed := false
	for _, item := range prepared {
		if err := InsertEvidenceSnapshotTx(tx, item.Snapshot); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE traffic_evidence_snapshots SET unreferenced_at=NULL WHERE id=$1`, item.Snapshot.ID); err != nil {
			return err
		}
		res, err := tx.Exec(`INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,role,note,position)
VALUES($1,$2,$3,$4,$5) ON CONFLICT(finding_id,snapshot_id) DO NOTHING`, findingID, item.Snapshot.ID, item.Ref.Role, item.Ref.Note, position)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n > 0 {
			changed = true
			position++
		}
	}
	if changed {
		return bumpEvidenceVersionTx(tx, findingID)
	}
	return nil
}

func bumpEvidenceVersionTx(tx *sql.Tx, findingID int64) error {
	_, err := tx.Exec(`UPDATE findings SET evidence_version=evidence_version+1 WHERE id=$1`, findingID)
	return err
}

func FindingTrafficTx(tx *sql.Tx, findingID int64) (*FindingTraffic, error) {
	out := &FindingTraffic{FindingID: findingID, Bindings: []FindingTrafficBinding{}}
	if err := tx.QueryRow(`SELECT evidence_version,report_evidence_version FROM findings WHERE id=$1`, findingID).Scan(&out.Version, &out.ReportVersion); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrFindingNotFound
		}
		return nil, err
	}
	rows, err := tx.Query(`SELECT b.id,b.finding_id,b.snapshot_id,b.role,b.note,b.position,b.created_at,to_jsonb(s)
FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.finding_id=$1 ORDER BY b.position,b.id`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var b FindingTrafficBinding
		var raw []byte
		if err := rows.Scan(&b.ID, &b.FindingID, &b.SnapshotID, &b.Role, &b.Note, &b.Position, &b.CreatedAt, &raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &b.Snapshot); err != nil {
			return nil, err
		}
		out.Bindings = append(out.Bindings, b)
	}
	return out, rows.Err()
}

func (d *DB) GetFindingTraffic(ctx context.Context, findingID int64) (out *FindingTraffic, err error) {
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error { var e error; out, e = FindingTrafficTx(tx, findingID); return e })
	return
}

func (d *DB) EditFindingTraffic(ctx context.Context, findingID, bindingID, version int64, role, note *string, remove bool, order []int64) error {
	if role != nil && !ValidTrafficRole(*role) {
		return errors.New("invalid traffic role")
	}
	return d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := LockFindingEvidenceTx(tx, findingID, &version); err != nil {
			return err
		}
		if order != nil {
			current, err := FindingTrafficTx(tx, findingID)
			if err != nil {
				return err
			}
			if len(order) != len(current.Bindings) {
				return ErrEvidenceConflict
			}
			ids := map[int64]bool{}
			for _, b := range current.Bindings {
				ids[b.ID] = true
			}
			for position, id := range order {
				if !ids[id] {
					return ErrEvidenceConflict
				}
				delete(ids, id)
				if _, err := tx.Exec(`UPDATE finding_traffic_bindings SET position=$1 WHERE finding_id=$2 AND id=$3`, position, findingID, id); err != nil {
					return err
				}
			}
		} else {
			var res sql.Result
			var err error
			if remove {
				res, err = tx.Exec(`DELETE FROM finding_traffic_bindings WHERE finding_id=$1 AND id=$2`, findingID, bindingID)
			} else {
				res, err = tx.Exec(`UPDATE finding_traffic_bindings SET role=COALESCE($3,role),note=COALESCE($4,note) WHERE finding_id=$1 AND id=$2`, findingID, bindingID, role, note)
			}
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			if n == 0 {
				return ErrEvidenceNotFound
			}
		}
		return bumpEvidenceVersionTx(tx, findingID)
	})
}

type RecordFindingInput struct {
	TaskID, ExplorationID, IntentID                      int64
	VulnClass, Name, Severity, Summary, Evidence, Worker string
	AssetIDs                                             []int64
	CWEID, OWASPCategory, CVSSVector                     string
	CVSSScore                                            float64
	AttackTechnique, Remediation, DetectionRule          string
	VerificationState, VerifiedBy                        string
	PoCSteps, PoCCommand, PoCBaseline                    string
	PoCObserved, PoCRetestCmd, HardeningSnippet          string
	CVEIDs, CPEURIs                                      []string
	CVSSVersionUsed, CVSSV4Vector                        string
	CVSSV4Score, EPSSScore, EPSSPercentile               float64
	IsKEV                                                bool
	KEVDueDate                                           *time.Time
	KEVRansomware                                        string
	AutumnRiskScore                                      float64
	AutumnPriorityTier                                   string
	AffectedVersion, FixedVersion                        string
	PatchAvailable                                       bool
	Ecosystem, FalsePositiveReason, CompensatingControls string
	ZeroDayRisk                                          bool
}

// DefaultSLAForSeverity computes the default target remediation due date from severity.
func DefaultSLAForSeverity(severity string, now time.Time) *time.Time {
	var days int
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case SeverityCritical:
		days = 7
	case SeverityHigh:
		days = 14
	case SeverityMedium:
		days = 30
	case SeverityLow:
		days = 90
	default:
		return nil
	}
	due := now.UTC().AddDate(0, 0, days)
	return &due
}

type RecordedFinding struct {
	FindingID    int64           `json:"finding_id,string"`
	NodeID       int64           `json:"finding_node_id,string"`
	Traffic      *FindingTraffic `json:"traffic"`
	Deduplicated bool            `json:"deduplicated,omitempty"`
	SeenCount    int             `json:"seen_count,omitempty"`
}

// ctx 由调用方传入本次事务所用的上下文（而非在内部取 context.Background）：
// 事务内新加的推送事件写入同样应受调用方的取消与超时约束。
func RecordFindingTx(ctx context.Context, tx *sql.Tx, in RecordFindingInput, prepared []PreparedTrafficEvidence) (*RecordedFinding, error) {
	if err := LockTaskEvidenceTx(tx, in.TaskID); err != nil {
		return nil, err
	}
	if in.TaskID > 0 {
		var expID int64
		if err := tx.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, in.TaskID).Scan(&expID); err != nil {
			return nil, err
		}
		if expID != in.ExplorationID {
			return nil, errors.New("finding task does not match exploration record")
		}
	}
	if in.IntentID > 0 {
		var ok bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent')`, in.IntentID, in.ExplorationID).Scan(&ok); err != nil {
			return nil, err
		}
		if !ok {
			return nil, errors.New("intent_id must belong to this task (linked task intents are read-only)")
		}
	}
	assets := in.AssetIDs
	if assets == nil {
		assets = []int64{}
	}
	raw, _ := json.Marshal(assets)
	fpTarget := strings.TrimSpace(in.Name)
	if len(assets) > 0 {
		idsCopy := append([]int64(nil), assets...)
		slices.Sort(idsCopy)
		// Canonicalize sorted asset IDs with vulnclass so concurrent workers reporting
		// the same bug on the same asset(s) merge cleanly instead of duplicating.
		parts := make([]string, 0, len(idsCopy))
		for _, id := range idsCopy {
			parts = append(parts, fmt.Sprint(id))
		}
		fpTarget = strings.Join(parts, ",") + "|" + fpTarget
	}
	fp := ""
	cvesClean := uniqueUpperStrings(in.CVEIDs)
	cpesClean := uniqueUpperStrings(in.CPEURIs)
	if in.TaskID > 0 && len(cvesClean) > 0 && len(assets) > 0 {
		idsCopy := append([]int64(nil), assets...)
		slices.Sort(idsCopy)
		parts := make([]string, 0, len(idsCopy))
		for _, id := range idsCopy {
			parts = append(parts, fmt.Sprint(id))
		}
		fp = FindingCVEFingerprint(strings.Join(parts, ","), cvesClean[0])
	} else if in.TaskID > 0 && (strings.TrimSpace(in.VulnClass) != "" || strings.TrimSpace(in.Name) != "") {
		fp = FindingFingerprint(fpTarget, in.VulnClass, "")
	}
	out := &RecordedFinding{SeenCount: 1}
	// Deduplicate inside the same task when a matching fingerprint already exists.
	if fp != "" {
		var existID int64
		var existNode sql.NullInt64
		var existSev, existEv string
		var existCount int
		err := tx.QueryRow(`SELECT id, node_id, severity, evidence, COALESCE(seen_count, 1) FROM findings WHERE task_id=$1 AND fingerprint=$2 ORDER BY id ASC LIMIT 1`, in.TaskID, fp).
			Scan(&existID, &existNode, &existSev, &existEv, &existCount)
		if err == nil && existID > 0 {
			newSev := existSev
			if SeverityRank(in.Severity) > SeverityRank(existSev) {
				newSev = in.Severity
			}
			newEv := existEv
			trimmedEv := strings.TrimSpace(in.Evidence)
			if trimmedEv != "" && !strings.Contains(existEv, trimmedEv) {
				if strings.TrimSpace(newEv) != "" {
					newEv = newEv + "\n\n---\nAdditional evidence (" + in.Worker + "):\n" + trimmedEv
				} else {
					newEv = trimmedEv
				}
			}
			newCount := existCount + 1
			if _, err := tx.Exec(`UPDATE findings SET
				severity=$2, evidence=$3, seen_count=$4,
				cwe_id=CASE WHEN cwe_id='' THEN $5 ELSE cwe_id END,
				owasp_category=CASE WHEN owasp_category='' THEN $6 ELSE owasp_category END,
				cvss_vector=CASE WHEN cvss_vector='' THEN $7 ELSE cvss_vector END,
				cvss_score=CASE WHEN cvss_score=0 THEN $8 ELSE cvss_score END,
				attack_technique=CASE WHEN attack_technique='' THEN $9 ELSE attack_technique END,
				remediation=CASE WHEN remediation='' THEN $10 ELSE remediation END,
				detection_rule=CASE WHEN detection_rule='' THEN $11 ELSE detection_rule END,
				poc_steps=CASE WHEN poc_steps='' THEN $12 ELSE poc_steps END,
				poc_command=CASE WHEN poc_command='' THEN $13 ELSE poc_command END,
				poc_baseline=CASE WHEN poc_baseline='' THEN $14 ELSE poc_baseline END,
				poc_observed=CASE WHEN poc_observed='' THEN $15 ELSE poc_observed END,
				poc_retest_cmd=CASE WHEN poc_retest_cmd='' THEN $16 ELSE poc_retest_cmd END,
				hardening_snippet=CASE WHEN hardening_snippet='' THEN $17 ELSE hardening_snippet END,
				cve_ids=(SELECT ARRAY(SELECT DISTINCT x FROM unnest(cve_ids || $18::text[]) x WHERE x <> '' ORDER BY x)),
				cpe_uris=(SELECT ARRAY(SELECT DISTINCT x FROM unnest(cpe_uris || $19::text[]) x WHERE x <> '' ORDER BY x)),
				cvss_v4_vector=CASE WHEN cvss_v4_vector='' THEN $20 ELSE cvss_v4_vector END,
				cvss_v4_score=CASE WHEN cvss_v4_score=0 THEN $21 ELSE cvss_v4_score END,
				epss_score=GREATEST(epss_score, $22),
				epss_percentile=GREATEST(epss_percentile, $23),
				is_kev=is_kev OR $24,
				kev_due_date=COALESCE(kev_due_date, $25),
				kev_ransomware=CASE WHEN kev_ransomware='' THEN $26 ELSE kev_ransomware END,
				autumn_risk_score=GREATEST(autumn_risk_score, $27),
				autumn_priority_tier=CASE WHEN $27 >= autumn_risk_score AND $28 <> '' THEN $28 ELSE autumn_priority_tier END,
				affected_version=CASE WHEN affected_version='' THEN $29 ELSE affected_version END,
				fixed_version=CASE WHEN fixed_version='' THEN $30 ELSE fixed_version END,
				patch_available=patch_available OR $31,
				ecosystem=CASE WHEN ecosystem='' THEN $32 ELSE ecosystem END,
				false_positive_reason=CASE WHEN false_positive_reason='' THEN $33 ELSE false_positive_reason END,
				compensating_controls=CASE WHEN compensating_controls='' THEN $34 ELSE compensating_controls END,
				zero_day_risk=zero_day_risk OR $35
				WHERE id=$1`,
				existID, newSev, newEv, newCount,
				strings.TrimSpace(in.CWEID), strings.TrimSpace(in.OWASPCategory),
				strings.TrimSpace(in.CVSSVector), in.CVSSScore,
				strings.TrimSpace(in.AttackTechnique), strings.TrimSpace(in.Remediation),
				strings.TrimSpace(in.DetectionRule),
				strings.TrimSpace(in.PoCSteps), strings.TrimSpace(in.PoCCommand),
				strings.TrimSpace(in.PoCBaseline), strings.TrimSpace(in.PoCObserved),
				strings.TrimSpace(in.PoCRetestCmd), strings.TrimSpace(in.HardeningSnippet),
				marshalStringArray(cvesClean), marshalStringArray(cpesClean), strings.TrimSpace(in.CVSSV4Vector), in.CVSSV4Score,
				in.EPSSScore, in.EPSSPercentile, in.IsKEV, in.KEVDueDate,
				strings.TrimSpace(in.KEVRansomware), in.AutumnRiskScore, strings.TrimSpace(in.AutumnPriorityTier),
				strings.TrimSpace(in.AffectedVersion), strings.TrimSpace(in.FixedVersion),
				in.PatchAvailable || strings.TrimSpace(in.FixedVersion) != "",
				strings.TrimSpace(in.Ecosystem), strings.TrimSpace(in.FalsePositiveReason),
				strings.TrimSpace(in.CompensatingControls), in.ZeroDayRisk); err != nil {
				return nil, err
			}
			if err := AddFindingTrafficTx(tx, existID, prepared); err != nil {
				return nil, err
			}
			out.FindingID = existID
			if existNode.Valid {
				out.NodeID = existNode.Int64
			}
			out.Deduplicated = true
			out.SeenCount = newCount
			out.Traffic, err = FindingTrafficTx(tx, out.FindingID)
			if err == nil {
				tmp := &DBFinding{
					Evidence: newEv, VerificationState: in.VerificationState,
					PoCSteps: in.PoCSteps, PoCCommand: in.PoCCommand, PoCBaseline: in.PoCBaseline,
					PoCObserved: in.PoCObserved, TrafficBindings: out.Traffic.Bindings,
				}
				_, _ = tx.Exec(`UPDATE findings SET proof_grade=$2, proof_hash=$3 WHERE id=$1`,
					existID, ComputeProofGrade(tmp), ComputeProofHash(tmp))
			}
			return out, err
		}
	}
	payload, _ := json.Marshal(map[string]any{"vulnclass": in.VulnClass, "name": in.Name, "severity": in.Severity, "summary": in.Summary, "evidence": map[string]any{"by": in.Worker, "poc": in.Evidence}})
	if err := tx.QueryRow(`INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin)
VALUES($1,'finding',$2,9,'confirmed',$3) RETURNING id`, in.ExplorationID, string(payload), in.Worker).Scan(&out.NodeID); err != nil {
		return nil, err
	}
	for _, asset := range in.AssetIDs {
		if _, err := tx.Exec(`INSERT INTO exploration_anchors(node_id,asset_id) VALUES($1,$2) ON CONFLICT DO NOTHING`, out.NodeID, asset); err != nil {
			return nil, err
		}
	}
	if in.IntentID > 0 {
		if _, err := tx.Exec(`INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id) VALUES($1,$2,$3,$4)`, in.ExplorationID, in.IntentID, RelYields, out.NodeID); err != nil {
			return nil, err
		}
	}
	vstate := strings.ToLower(strings.TrimSpace(in.VerificationState))
	if vstate == "" {
		vstate = "unverified"
	}
	var verifiedAt any
	if vstate == "confirmed" && strings.TrimSpace(in.VerifiedBy) != "" {
		verifiedAt = time.Now().UTC()
	}
	var slaDue any
	if due := DefaultSLAForSeverity(in.Severity, time.Now()); due != nil {
		slaDue = *due
	}
	tmpBindings := make([]FindingTrafficBinding, 0, len(prepared))
	for _, p := range prepared {
		tmpBindings = append(tmpBindings, FindingTrafficBinding{Role: p.Ref.Role, Snapshot: p.Snapshot})
	}
	tmpProof := &DBFinding{
		Evidence: in.Evidence, VerificationState: vstate,
		PoCSteps: in.PoCSteps, PoCCommand: in.PoCCommand, PoCBaseline: in.PoCBaseline,
		PoCObserved: in.PoCObserved, TrafficBindings: tmpBindings,
	}
	proofGrade := ComputeProofGrade(tmpProof)
	proofHash := ComputeProofHash(tmpProof)
	if err := tx.QueryRow(`INSERT INTO findings(
		task_id,node_id,vulnclass,name,severity,summary,evidence,worker,asset_ids,fingerprint,seen_count,
		cwe_id,owasp_category,cvss_vector,cvss_score,attack_technique,remediation,detection_rule,
		verification_state,verified_by,verified_at,sla_due_at,
		poc_steps,poc_command,poc_baseline,poc_observed,poc_retest_cmd,hardening_snippet,proof_grade,proof_hash,
		cve_ids,cpe_uris,cvss_version_used,cvss_v4_vector,cvss_v4_score,epss_score,epss_percentile,
		is_kev,kev_due_date,kev_ransomware,autumn_risk_score,autumn_priority_tier,
		affected_version,fixed_version,patch_available,ecosystem,false_positive_reason,compensating_controls,zero_day_risk)
VALUES(NULLIF($1,0),$2,$3,$4,$5,$6,$7,$8,$9,$10,1,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31,$32,$33,$34,$35,$36,$37,$38,$39,$40,$41,$42,$43,$44,$45,$46,$47,$48) RETURNING id`,
		in.TaskID, out.NodeID, in.VulnClass, in.Name, in.Severity, in.Summary, in.Evidence, in.Worker, string(raw), fp,
		strings.TrimSpace(in.CWEID), strings.TrimSpace(in.OWASPCategory),
		strings.TrimSpace(in.CVSSVector), in.CVSSScore,
		strings.TrimSpace(in.AttackTechnique), strings.TrimSpace(in.Remediation),
		strings.TrimSpace(in.DetectionRule), vstate, strings.TrimSpace(in.VerifiedBy),
		verifiedAt, slaDue,
		strings.TrimSpace(in.PoCSteps), strings.TrimSpace(in.PoCCommand),
		strings.TrimSpace(in.PoCBaseline), strings.TrimSpace(in.PoCObserved),
		strings.TrimSpace(in.PoCRetestCmd), strings.TrimSpace(in.HardeningSnippet),
		proofGrade, proofHash,
		marshalStringArray(cvesClean), marshalStringArray(cpesClean), strings.TrimSpace(in.CVSSVersionUsed),
		strings.TrimSpace(in.CVSSV4Vector), in.CVSSV4Score, in.EPSSScore, in.EPSSPercentile,
		in.IsKEV, in.KEVDueDate, strings.TrimSpace(in.KEVRansomware),
		in.AutumnRiskScore, strings.TrimSpace(in.AutumnPriorityTier),
		strings.TrimSpace(in.AffectedVersion), strings.TrimSpace(in.FixedVersion),
		in.PatchAvailable || strings.TrimSpace(in.FixedVersion) != "",
		strings.TrimSpace(in.Ecosystem), strings.TrimSpace(in.FalsePositiveReason),
		strings.TrimSpace(in.CompensatingControls), in.ZeroDayRisk).Scan(&out.FindingID); err != nil {
		return nil, err
	}
	// 在**同一事务**里登记一条推送事件：提交即保证「漏洞落库」与「推送任务存在」
	// 原子一致，不存在提交成功却没入队、消息永久丢失的窗口。
	// 这里的失败被隔离在保存点上、不影响漏洞写入（见函数注释），因此忽略返回值。
	RecordNotificationEventTx(ctx, tx, notify.EventFindingCreated, out.FindingID, notify.Snapshot{
		Kind:      notify.EventFindingCreated,
		FindingID: out.FindingID,
		TaskID:    in.TaskID,
		VulnClass: in.VulnClass,
		Name:      in.Name,
		Severity:  in.Severity,
		Summary:   in.Summary,
		AssetIDs:  assets,
	})
	if err := AddFindingTrafficTx(tx, out.FindingID, prepared); err != nil {
		return nil, err
	}
	var err error
	out.Traffic, err = FindingTrafficTx(tx, out.FindingID)
	return out, err
}

// RecordFinding is the atomic legacy/no-recorder path used by tools and tests.
func (s *ExplorationStore) RecordFinding(ctx context.Context, in RecordFindingInput) (out *RecordedFinding, err error) {
	in.ExplorationID = s.expID
	err = s.db.WithEvidenceTx(ctx, func(tx *sql.Tx) error { var e error; out, e = RecordFindingTx(ctx, tx, in, nil); return e })
	return
}

func (d *DB) FindingIDByNodeID(nodeID int64) (id int64, err error) {
	err = d.QueryRow(`SELECT id FROM findings WHERE node_id=$1`, nodeID).Scan(&id)
	return
}

// PopulateFindingTrafficIDs only enriches already-visible nodes. It performs no
// discovery or ID guessing, and leaves the legacy node ID unchanged.
func (s *ExplorationStore) PopulateFindingTrafficIDs(nodes []*Node) error {
	byID := map[int64]*Node{}
	var args []any
	var placeholders []string
	for _, n := range nodes {
		if n == nil || n.Kind != KindFinding || byID[n.ID] != nil {
			continue
		}
		byID[n.ID] = n
		args = append(args, n.ID)
		placeholders = append(placeholders, fmt.Sprintf("$%d", len(args)))
	}
	if len(args) == 0 {
		return nil
	}
	rows, err := s.db.Query(`SELECT f.id,f.node_id,(SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=f.id) FROM findings f WHERE f.node_id IN (`+strings.Join(placeholders, ",")+`)`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var findingID, nodeID int64
		var count int
		if err := rows.Scan(&findingID, &nodeID, &count); err != nil {
			return err
		}
		n := byID[nodeID]
		n.FindingID, n.FindingNodeID, n.TrafficCount = findingID, nodeID, count
	}
	return rows.Err()
}

func (d *DB) SetFindingReportVersionByNodeID(ctx context.Context, nodeID int64, report string, version *int64) (n int64, err error) {
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		var id int64
		if err := tx.QueryRow(`SELECT id FROM findings WHERE node_id=$1`, nodeID).Scan(&id); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return err
		}
		if err := LockFindingEvidenceTx(tx, id, version); err != nil {
			return err
		}
		res, err := tx.Exec(`UPDATE findings SET report=$2,report_evidence_version=COALESCE($3::bigint,CASE WHEN evidence_version=0 THEN 0 ELSE -1 END) WHERE id=$1`, id, report, version)
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	return
}
