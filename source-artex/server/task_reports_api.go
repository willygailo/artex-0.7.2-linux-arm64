package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/report"
	"github.com/Autumn-27/artex/surface"
)

func (s *Server) generateTaskReportSnapshot(ctx context.Context, t *Task, kind, customTitle string, includeUnverified bool) (*db.TaskReportSummary, error) {
	if t == nil || s.m == nil || s.m.pg == nil {
		return nil, fmt.Errorf("task or database unavailable")
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return nil, fmt.Errorf("invalid task id %q", t.ID)
	}
	normKind, ok := db.ValidTaskReportKind(kind)
	if !ok {
		normKind = "live"
	}

	fs, err := s.m.pg.ListFindingsForExport(db.FindingFilter{TaskID: t.ID}, nil)
	if err != nil {
		return nil, err
	}
	stage, err := os.MkdirTemp("", "artex-task-report-")
	if err == nil {
		defer os.RemoveAll(stage)
		if serr := s.evidenceStore().StageFindingsExport(ctx, fs, stage, false); serr != nil {
			log.Printf("[report] task=%d stage findings export warning: %v", taskID, serr)
		}
	}

	title := strings.TrimSpace(customTitle)
	if title == "" {
		if strings.TrimSpace(t.Name) != "" {
			title = t.Name
		} else {
			title = "Task #" + t.ID + " Assessment Report"
		}
	}
	meta := report.TaskReportMeta{
		Kind:              normKind,
		TaskTitle:         title,
		Goal:              t.Goal,
		TaskStatus:        s.m.TaskStatus(t.ID),
		IncludeUnverified: includeUnverified,
		GeneratedAt:       time.Now(),
	}
	if s.m.assets != nil {
		if roe, err := s.m.assets.GetTaskRoE(taskID); err == nil && roe != nil {
			meta.RoEClient = roe.Client
			meta.RoERef = roe.AuthRef
			meta.RoEProfile = roe.Profile
		}
		if assets, aErr := s.m.assets.QueryByTask(taskID, "", 500, 0); aErr == nil && len(assets) > 0 {
			groups, _ := surface.BuildAssetGroups(assets, fs)
			meta.ExposurePaths, meta.TopFixes = surface.BuildExposurePaths(groups, fs)
		}
	}
	meta.Assumptions, meta.Fallbacks = collectTaskAssumptionsAndFallbacks(t)

	counts := report.ComputeTaskReportCounts(fs)
	scorecard := report.BuildHardeningScorecard(fs)
	md := report.TaskReportMarkdown(fs, meta)
	htmlBody := report.TaskReportHTML(fs, meta)
	if normKind == "cve_final" {
		md = report.FinalCVEReportMarkdown(fs, meta)
		htmlBody = report.FinalCVEReportHTML(fs, meta)
	}
	sarifBytes, _ := report.FindingsSARIF(fs, meta.GeneratedAt)
	csvBytes := report.FindingsCSV(fs)
	dtos := make([]FindingDTO, 0, len(fs))
	for _, f := range fs {
		dtos = append(dtos, findingFromDB(f, nil))
	}
	findingsJSONBytes, _ := json.Marshal(dtos)
	h := sha256.New()
	for _, part := range []string{md, htmlBody, string(sarifBytes), string(findingsJSONBytes), string(csvBytes)} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	bundleHash := hex.EncodeToString(h.Sum(nil))

	return s.m.pg.SaveTaskReport(db.TaskReport{
		TaskReportSummary: db.TaskReportSummary{
			TaskID:            taskID,
			Kind:              normKind,
			Title:             title,
			TaskStatus:        meta.TaskStatus,
			IncludeUnverified: includeUnverified,
			Counts:            counts,
			HardeningScore:    scorecard.Score,
		},
		MarkdownBody: md,
		HTMLBody:     htmlBody,
		SARIFBody:    string(sarifBytes),
		FindingsJSON: string(findingsJSONBytes),
		CSVBody:      string(csvBytes),
		BundleSHA256: bundleHash,
	})
}

func collectTaskAssumptionsAndFallbacks(t *Task) (assumptions, fallbacks []string) {
	if t == nil || t.Store == nil {
		return nil, nil
	}
	seenA := map[string]bool{}
	seenF := map[string]bool{}
	addA := func(raw string) {
		c := strings.TrimSpace(guard.RedactSecrets(raw))
		if c == "" {
			return
		}
		k := strings.ToLower(c)
		if !seenA[k] {
			seenA[k] = true
			assumptions = append(assumptions, c)
		}
	}
	addF := func(raw string) {
		c := strings.TrimSpace(guard.RedactSecrets(raw))
		if c == "" {
			return
		}
		k := strings.ToLower(c)
		if !seenF[k] {
			seenF[k] = true
			fallbacks = append(fallbacks, c)
		}
	}
	for _, kind := range []string{db.KindFact, db.KindIntent} {
		nodes, err := t.Store.ListByKind(kind, 500)
		if err != nil {
			continue
		}
		for _, n := range nodes {
			if n == nil || len(n.Payload) == 0 {
				continue
			}
			var p struct {
				Assumptions      []string `json:"assumptions"`
				Fallback         string   `json:"fallback"`
				FallbackDefaults []string `json:"fallback_defaults"`
			}
			if json.Unmarshal(n.Payload, &p) != nil {
				continue
			}
			for _, a := range p.Assumptions {
				addA(a)
			}
			if p.Fallback != "" {
				addF(p.Fallback)
			}
			for _, fb := range p.FallbackDefaults {
				addF(fb)
			}
		}
	}
	return assumptions, fallbacks
}

func (s *Server) taskReportsList(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	rows, err := s.m.pg.ListTaskReports(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": rows})
}

func (s *Server) taskReportGenerate(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	var req struct {
		Kind              string `json:"kind"`
		Title             string `json:"title"`
		IncludeUnverified *bool  `json:"include_unverified"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&req)
	}
	includeUnverified := true
	if req.IncludeUnverified != nil {
		includeUnverified = *req.IncludeUnverified
	}
	kind := req.Kind
	if strings.TrimSpace(kind) == "" {
		st := s.m.TaskStatus(t.ID)
		switch st {
		case "paused":
			kind = "paused"
		case "done", "failed", "timeout":
			kind = "final"
		default:
			kind = "live"
		}
	}
	snap, err := s.generateTaskReportSnapshot(r.Context(), t, kind, req.Title, includeUnverified)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, snap)
}

func (s *Server) taskReportDownload(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	rid, err := strconv.ParseInt(r.PathValue("rid"), 10, 64)
	if err != nil || rid <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid report id")
		return
	}
	rep, err := s.m.pg.GetTaskReport(taskID, rid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rep == nil {
		writeErr(w, http.StatusNotFound, "report snapshot not found")
		return
	}

	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "html"
	}
	stamp := rep.CreatedAt.Format("20060102-150405")
	base := fmt.Sprintf("artex-task%d-%s-r%d-%s", taskID, rep.Kind, rep.ID, stamp)
	setDL := func(ct, name string) {
		w.Header().Set("Content-Type", ct)
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
		if rep.BundleSHA256 != "" {
			w.Header().Set("X-Artex-Snapshot-SHA256", rep.BundleSHA256)
		}
	}

	switch format {
	case "html":
		setDL("text/html; charset=utf-8", base+".html")
		_, _ = io.WriteString(w, rep.HTMLBody)
	case "md", "markdown":
		setDL("text/markdown; charset=utf-8", base+".md")
		_, _ = io.WriteString(w, rep.MarkdownBody)
	case "sarif":
		setDL("application/sarif+json; charset=utf-8", base+".sarif.json")
		_, _ = io.WriteString(w, rep.SARIFBody)
	case "json", "csv":
		if format == "csv" && strings.TrimSpace(rep.CSVBody) != "" {
			setDL("text/csv; charset=utf-8", base+".csv")
			_, _ = io.WriteString(w, rep.CSVBody)
			return
		}
		if format == "json" && strings.TrimSpace(rep.FindingsJSON) != "" {
			setDL("application/json; charset=utf-8", base+".json")
			_ = json.NewEncoder(w).Encode(map[string]any{"report": rep.TaskReportSummary, "findings": json.RawMessage(rep.FindingsJSON)})
			return
		}
		fs, err := s.m.pg.ListFindingsForExport(db.FindingFilter{TaskID: t.ID}, nil)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if format == "csv" {
			setDL("text/csv; charset=utf-8", base+".csv")
			_, _ = w.Write(report.FindingsCSV(fs))
			return
		}
		setDL("application/json; charset=utf-8", base+".json")
		dtos := make([]FindingDTO, 0, len(fs))
		for _, f := range fs {
			dtos = append(dtos, findingFromDB(f, nil))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"report": rep.TaskReportSummary, "findings": dtos})
		return
	case "md-zip":
		fs, err := s.m.pg.ListFindingsForExport(db.FindingFilter{TaskID: t.ID}, nil)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		stage, err := os.MkdirTemp("", "artex-report-zip-")
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		defer os.RemoveAll(stage)
		if err = s.evidenceStore().StageFindingsExport(r.Context(), fs, stage, true); err != nil {
			evidenceError(w, err)
			return
		}
		zipPath := filepath.Join(stage, "bundle.zip")
		if err := buildFindingsEvidenceZip(zipPath, fs, stage, rep.CreatedAt); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		zf, err := os.Open(zipPath)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		defer zf.Close()
		setDL("application/zip", base+".zip")
		_, _ = io.Copy(w, zf)
	default:
		writeErr(w, http.StatusBadRequest, "unsupported format (use html, md, md-zip, sarif, json, or csv)")
	}
}
