package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/cveintel"
	"github.com/Autumn-27/artex/db"
)

func (s *Server) cveService() *cveintel.Service {
	if s.cveIntel != nil {
		return s.cveIntel
	}
	return cveintel.NewService(s.m.pg, cveintel.DefaultConfig())
}

func (s *Server) cveLookup(w http.ResponseWriter, r *http.Request) {
	id := strings.ToUpper(strings.TrimSpace(r.PathValue("id")))
	refresh := r.URL.Query().Get("refresh") == "1" || strings.EqualFold(r.URL.Query().Get("refresh"), "true")
	entry, warnings, err := s.cveService().LookupCVE(r.Context(), id, refresh)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"cve":      entry,
		"warnings": warnings,
		"online":   s.cveService().Online(),
	})
}

func (s *Server) cveSearch(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var minEPSS, minCVSS float64
	if v := strings.TrimSpace(q.Get("min_epss")); v != "" {
		minEPSS, _ = strconv.ParseFloat(v, 64)
	}
	if v := strings.TrimSpace(q.Get("min_cvss")); v != "" {
		minCVSS, _ = strconv.ParseFloat(v, 64)
	}
	limit, _ := strconv.Atoi(q.Get("limit"))
	rows, err := s.m.pg.SearchCVEIntel(db.CVEIntelFilter{
		Query:     q.Get("q"),
		Ecosystem: q.Get("ecosystem"),
		OnlyKEV:   q.Get("is_kev") == "1" || strings.EqualFold(q.Get("is_kev"), "true"),
		MinEPSS:   minEPSS,
		MinCVSS:   minCVSS,
		Limit:     limit,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":  rows,
		"count":  len(rows),
		"online": s.cveService().Online(),
	})
}

func (s *Server) cveSync(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Source string   `json:"source"` // kev | epss | cve_ids
		CVEIDs []string `json:"cve_ids"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&req)
	}
	src := strings.ToLower(strings.TrimSpace(req.Source))
	if src == "" {
		src = "kev"
	}
	svc := s.cveService()
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()

	switch src {
	case "kev":
		n, err := svc.SyncKEV(ctx)
		if err != nil {
			writeErr(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"source": "kev", "items_synced": n})
	case "epss":
		ids := req.CVEIDs
		if len(ids) == 0 {
			rows, _ := s.m.pg.SearchCVEIntel(db.CVEIntelFilter{Limit: 100})
			for _, row := range rows {
				ids = append(ids, row.CVEID)
			}
		}
		res, err := svc.FetchEPSS(ctx, ids)
		if err != nil {
			writeErr(w, http.StatusBadGateway, err.Error())
			return
		}
		for _, ent := range res {
			_ = s.m.pg.UpsertCVEIntel(ent.ToDBRecord(24 * time.Hour))
		}
		writeJSON(w, http.StatusOK, map[string]any{"source": "epss", "items_synced": len(res)})
	default:
		writeErr(w, http.StatusBadRequest, "unsupported sync source (use kev or epss)")
	}
}

func (s *Server) cveSyncStatus(w http.ResponseWriter, r *http.Request) {
	runs, err := s.m.pg.LatestCVESyncRuns()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	posture, _ := s.m.pg.VulnPostureStats(0)
	writeJSON(w, http.StatusOK, map[string]any{
		"online":            s.cveService().Online(),
		"runs":              runs,
		"total_cves_cached": posture.TotalCVEsCached,
		"total_kev_cached":  posture.TotalKEVCached,
	})
}

func (s *Server) cveImport(w http.ResponseWriter, r *http.Request) {
	kind := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("kind")))
	if kind == "" {
		kind = "snapshot"
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 25*1024*1024+1))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(body) > 25*1024*1024 {
		writeErr(w, http.StatusRequestEntityTooLarge, "snapshot exceeds 25MB limit")
		return
	}
	var count int
	if kind == "kev" {
		count, err = s.cveService().ImportKEVBytes(body)
	} else {
		count, err = s.cveService().ImportSnapshotBytes(body)
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	runID, _ := s.m.pg.StartCVESyncRun("import_" + kind)
	if runID > 0 {
		_ = s.m.pg.FinishCVESyncRun(runID, "completed", count, "", "")
	}
	writeJSON(w, http.StatusOK, map[string]any{"kind": kind, "items_imported": count})
}

func (s *Server) cveCorrelateTask(w http.ResponseWriter, r *http.Request) {
	tid, _ := strconv.ParseInt(r.PathValue("taskID"), 10, 64)
	dups, err := s.m.pg.ListDuplicateCVEFindingGroups(tid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"task_id": tid, "duplicate_groups": dups})
}

func (s *Server) findingCVEEnrich(w http.ResponseWriter, r *http.Request) {
	fid, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || fid <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid finding id")
		return
	}
	var req struct {
		CVEIDs      []string `json:"cve_ids"`
		Exposure    string   `json:"exposure"`
		Criticality string   `json:"criticality"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&req)
	}
	f, err := s.m.pg.GetFinding(fid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if f == nil {
		writeErr(w, http.StatusNotFound, "finding not found")
		return
	}
	cves := append([]string(nil), req.CVEIDs...)
	if len(cves) == 0 {
		cves = append(cves, f.CVEIDs...)
	}
	if len(cves) == 0 {
		cves = cveintel.ExtractCVEIDs(f.Name + " " + f.Summary + " " + f.Evidence)
	}
	svc := s.cveService()
	var merged *cveintel.IntelEntry
	var warnings []string
	for _, cid := range cves {
		ent, ws, err := svc.LookupCVE(r.Context(), cid, false)
		warnings = append(warnings, ws...)
		if err != nil || ent == nil {
			continue
		}
		fix := ""
		if len(ent.FixedVersions) > 0 {
			fix = ent.FixedVersions[0]
		}
		_ = s.m.pg.LinkFindingCVE(db.FindingCVELink{
			FindingID:       fid,
			CVEID:           ent.CVEID,
			AffectedVersion: f.AffectedVersion,
			FixedVersion:    fix,
			MatchSource:     "api_enrich",
			IsPrimary:       cid == cves[0],
		})
		merged = cveintel.MergeEntries(merged, ent)
	}

	riskIn := cveintel.AutumnRiskInput{
		Severity: f.Severity, CVSSV31Score: f.CVSSScore, CVSSV4Score: f.CVSSV4Score,
		EPSSScore: f.EPSSScore, EPSSPercentile: f.EPSSPercentile,
		IsKEV: f.IsKEV, KEVRansomware: f.KEVRansomware,
		Exposure: req.Exposure, Criticality: req.Criticality,
		ProofGrade: f.ProofGrade, PatchAvailable: f.PatchAvailable,
		FixedVersion: f.FixedVersion, ZeroDayRisk: f.ZeroDayRisk,
		CompensatingControls: f.CompensatingControls,
	}
	upd := db.FindingCVEEnrichUpdate{CVEIDs: cves}
	if merged != nil {
		if merged.CVSSV31Score > riskIn.CVSSV31Score {
			riskIn.CVSSV31Score = merged.CVSSV31Score
		}
		if merged.CVSSV4Score > riskIn.CVSSV4Score {
			riskIn.CVSSV4Score = merged.CVSSV4Score
		}
		if merged.EPSSScore > riskIn.EPSSScore {
			riskIn.EPSSScore = merged.EPSSScore
			riskIn.EPSSPercentile = merged.EPSSPercentile
		}
		riskIn.IsKEV = riskIn.IsKEV || merged.IsKEV
		if merged.KEVRansomware != "" {
			riskIn.KEVRansomware = merged.KEVRansomware
		}
		fix := ""
		if len(merged.FixedVersions) > 0 {
			fix = merged.FixedVersions[0]
		}
		if fix != "" {
			riskIn.FixedVersion = fix
			riskIn.PatchAvailable = true
		}
		riskIn.ZeroDayRisk = merged.ZeroDayRisk
		upd.CPEURIs = merged.CPEURIs
		if len(merged.CWEIDs) > 0 {
			upd.CWEID = merged.CWEIDs[0]
		}
		upd.CVSSV31Vector = merged.CVSSV31Vector
		upd.CVSSV31Score = merged.CVSSV31Score
		upd.CVSSV4Vector = merged.CVSSV4Vector
		upd.CVSSV4Score = merged.CVSSV4Score
		upd.EPSSScore = merged.EPSSScore
		upd.EPSSPercentile = merged.EPSSPercentile
		upd.IsKEV = merged.IsKEV
		upd.KEVDueDate = merged.KEVDueDate
		upd.KEVRansomware = merged.KEVRansomware
		upd.FixedVersion = fix
		upd.PatchAvailable = fix != ""
		if len(merged.Ecosystems) > 0 {
			upd.Ecosystem = merged.Ecosystems[0]
		}
	}
	scored := cveintel.ScoreAutumnRisk(riskIn)
	due := time.Now().UTC().Add(time.Duration(scored.SLAHours) * time.Hour)
	upd.CVSSVersionUsed = scored.CVSSVersionUsed
	upd.AutumnRiskScore = scored.Score
	upd.AutumnTier = scored.Tier
	upd.ZeroDayRisk = scored.ZeroDayRisk
	upd.SLADueAt = &due
	if err := s.m.pg.UpdateFindingCVEIntel(fid, upd); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	updated, _ := s.m.pg.GetFinding(fid)
	writeJSON(w, http.StatusOK, map[string]any{
		"finding":     findingFromDB(updated, nil),
		"autumn_risk": scored,
		"warnings":    warnings,
	})
}

func (s *Server) findingRemediationGet(w http.ResponseWriter, r *http.Request) {
	fid, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || fid <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid finding id")
		return
	}
	rec, err := s.m.pg.GetRemediation(fid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rec == nil {
		writeJSON(w, http.StatusOK, map[string]any{"finding_id": fid, "state": "open", "backport_status": "unknown"})
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) findingRemediationPut(w http.ResponseWriter, r *http.Request) {
	fid, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || fid <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid finding id")
		return
	}
	var req db.RemediationRecord
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	req.FindingID = fid
	saved, err := s.m.pg.UpsertRemediation(req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// Recompute residual Autumn Risk Score with documented compensating controls.
	if f, err := s.m.pg.GetFinding(fid); err == nil && f != nil {
		ar := cveintel.ScoreAutumnRisk(cveintel.AutumnRiskInput{
			Severity: f.Severity, CVSSV31Score: f.CVSSScore, CVSSV4Score: f.CVSSV4Score,
			EPSSScore: f.EPSSScore, EPSSPercentile: f.EPSSPercentile,
			IsKEV: f.IsKEV, KEVRansomware: f.KEVRansomware,
			ProofGrade: f.ProofGrade, PatchAvailable: f.PatchAvailable || saved.PatchAvailable,
			FixedVersion: f.FixedVersion, ZeroDayRisk: f.ZeroDayRisk,
			CompensatingControls: saved.CompensatingControls,
		})
		_ = s.m.pg.UpdateFindingCVEIntel(fid, db.FindingCVEEnrichUpdate{
			CVSSVersionUsed: ar.CVSSVersionUsed,
			AutumnRiskScore: ar.Score,
			AutumnTier:      ar.Tier,
			ZeroDayRisk:     ar.ZeroDayRisk,
		})
	}
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) dashboardVulnPosture(w http.ResponseWriter, r *http.Request) {
	tid, _ := strconv.ParseInt(r.URL.Query().Get("task_id"), 10, 64)
	st, err := s.m.pg.VulnPostureStats(tid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}
