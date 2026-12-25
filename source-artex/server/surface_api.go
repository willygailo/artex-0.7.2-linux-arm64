package server

import (
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/surface"
)

func (s *Server) loadTaskSurfaceInputs(w http.ResponseWriter, r *http.Request) (int64, []*db.Asset, []*db.DBFinding, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return 0, nil, nil, false
	}
	var assets []*db.Asset
	if s.m != nil && s.m.assets != nil {
		if rows, qErr := s.m.assets.QueryByTask(id, "", 500, 0); qErr == nil {
			assets = rows
		}
	}
	var findings []*db.DBFinding
	if s.m != nil && s.m.pg != nil {
		if rows, fErr := s.m.pg.ListFindingsForExport(db.FindingFilter{TaskID: strconv.FormatInt(id, 10)}, nil); fErr == nil {
			findings = rows
		}
	}
	return id, assets, findings, true
}

func (s *Server) taskSurfaceGet(w http.ResponseWriter, r *http.Request) {
	id, assets, findings, ok := s.loadTaskSurfaceInputs(w, r)
	if !ok {
		return
	}
	layers := surface.BuildLayerSummaries(assets, findings)
	dbPosture := surface.BuildDBPosture(assets, findings)
	links, chokes := surface.BuildExposureGraph(id, assets, findings)
	groups, edgesByGroup := surface.BuildAssetGroups(assets, findings)
	paths, topFixes := surface.BuildExposurePaths(groups, findings)
	if s.m != nil && s.m.pg != nil {
		if stored, err := surface.NewStore(s.m.pg).ListLinks(r.Context(), id); err == nil && len(stored) > 0 {
			links = stored
		}
	}
	if links == nil {
		links = []surface.ExposureLink{}
	}
	if chokes == nil {
		chokes = []surface.ChokePoint{}
	}
	writeJSON(w, http.StatusOK, surface.TaskSurfaceSnapshot{
		TaskID:        id,
		Layers:        layers,
		DBPosture:     dbPosture,
		Links:         links,
		ChokePoints:   chokes,
		Groups:        groups,
		EdgesByGroup:  edgesByGroup,
		ExposurePaths: paths,
		TopFixes:      topFixes,
	})
}

func (s *Server) taskSurfaceRebuild(w http.ResponseWriter, r *http.Request) {
	id, assets, findings, ok := s.loadTaskSurfaceInputs(w, r)
	if !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	layers := surface.BuildLayerSummaries(assets, findings)
	dbPosture := surface.BuildDBPosture(assets, findings)
	links, chokes := surface.BuildExposureGraph(id, assets, findings)
	groups, edgesByGroup := surface.BuildAssetGroups(assets, findings)
	paths, topFixes := surface.BuildExposurePaths(groups, findings)
	if err := surface.NewStore(pg).ReplaceLinks(r.Context(), id, links); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	stored, _ := surface.NewStore(pg).ListLinks(r.Context(), id)
	if stored == nil {
		stored = links
	}
	if stored == nil {
		stored = []surface.ExposureLink{}
	}
	if chokes == nil {
		chokes = []surface.ChokePoint{}
	}
	writeJSON(w, http.StatusOK, surface.TaskSurfaceSnapshot{
		TaskID:        id,
		Layers:        layers,
		DBPosture:     dbPosture,
		Links:         stored,
		ChokePoints:   chokes,
		Groups:        groups,
		EdgesByGroup:  edgesByGroup,
		ExposurePaths: paths,
		TopFixes:      topFixes,
	})
}
