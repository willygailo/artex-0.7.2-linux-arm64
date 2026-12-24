package server

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/ingest"
)

func (s *Server) sbomList(w http.ResponseWriter, r *http.Request) {
	tid, _ := strconv.ParseInt(r.URL.Query().Get("task_id"), 10, 64)
	docs, err := s.m.pg.ListSBOMDocuments(tid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sboms": docs})
}

func (s *Server) sbomUpload(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	format := strings.ToLower(strings.TrimSpace(q.Get("format")))
	if format == "" {
		format = "syft-cyclonedx"
	}
	if format != "syft-cyclonedx" && format != "spdx-json" {
		writeErr(w, http.StatusBadRequest, "format must be syft-cyclonedx or spdx-json")
		return
	}
	name := strings.TrimSpace(q.Get("name"))
	if name == "" {
		name = "uploaded-" + format + ".json"
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 25*1024*1024+1))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(raw) > 25*1024*1024 {
		writeErr(w, http.StatusRequestEntityTooLarge, "SBOM payload exceeds 25MB limit")
		return
	}
	res, err := ingest.ParseBytes(format, name, raw, ingest.Options{})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	doc := db.SBOMDocument{
		Name:   name,
		Format: format,
	}
	sum := sha256.Sum256(raw)
	doc.SHA256 = hex.EncodeToString(sum[:])
	if tid, err := strconv.ParseInt(q.Get("task_id"), 10, 64); err == nil && tid > 0 {
		doc.TaskID = &tid
	}
	if aid, err := strconv.ParseInt(q.Get("asset_id"), 10, 64); err == nil && aid > 0 {
		doc.AssetID = &aid
	}
	comps := make([]db.AssetComponent, 0, len(res.Components))
	for _, c := range res.Components {
		comps = append(comps, db.AssetComponent{
			Ecosystem: c.Ecosystem, Name: c.Name, Version: c.Version,
			PURL: c.PURL, CPE: c.CPE, PkgType: c.PkgType, License: c.License,
		})
	}
	saved, err := s.m.pg.SaveSBOMWithComponents(doc, raw, comps)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"sbom": saved, "stats": res.Stats})
}

func (s *Server) sbomComponents(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid sbom id")
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	comps, err := s.m.pg.ListAssetComponents(id, q.Get("ecosystem"), q.Get("pkg_type"), q.Get("q"), limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"components": comps, "count": len(comps)})
}

func (s *Server) sbomScanOSV(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid sbom id")
		return
	}
	comps, err := s.m.pg.ListAssetComponents(id, "", "", "", 2000)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	svc := s.cveService()
	type match struct {
		Component db.AssetComponent `json:"component"`
		CVEs      []string          `json:"cves"`
	}
	matches := []match{}
	warnings := []string{}
	scanned := 0
	for _, c := range comps {
		if c.PURL == "" && (c.Ecosystem == "" || c.Name == "") {
			continue
		}
		scanned++
		vulns, err := svc.QueryOSV(r.Context(), c.Ecosystem, c.Name, c.Version, c.PURL)
		if err != nil {
			if len(warnings) < 25 {
				warnings = append(warnings, c.Name+"@"+c.Version+": "+err.Error())
			}
			continue
		}
		if len(vulns) == 0 {
			continue
		}
		ids := make([]string, 0, len(vulns))
		for _, v := range vulns {
			ids = append(ids, v.CVEID)
		}
		matches = append(matches, match{Component: c, CVEs: ids})
	}
	writeJSON(w, http.StatusOK, map[string]any{"sbom_id": id, "scanned": scanned, "matches": matches, "warnings": warnings, "truncated": len(comps) >= 2000})
}

func (s *Server) sbomDiff(w http.ResponseWriter, r *http.Request) {
	baseID, err1 := strconv.ParseInt(r.URL.Query().Get("base"), 10, 64)
	targetID, err2 := strconv.ParseInt(r.URL.Query().Get("target"), 10, 64)
	if err1 != nil || err2 != nil || baseID <= 0 || targetID <= 0 {
		writeErr(w, http.StatusBadRequest, "base and target SBOM ids are required")
		return
	}
	diff, err := s.m.pg.DiffSBOMDocuments(baseID, targetID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, diff)
}
