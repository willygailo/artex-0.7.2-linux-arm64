package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

func (s *Server) taskRoEGet(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	roe, err := s.m.assets.GetTaskRoE(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if roe == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"task_id": id,
			"profile": "standard",
			"active":  false,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"task_id":    roe.TaskID,
		"client":     roe.Client,
		"auth_ref":   roe.AuthRef,
		"approver":   roe.Approver,
		"profile":    roe.Profile,
		"notes":      roe.Notes,
		"expires_at": roe.ExpiresAt,
		"updated_at": roe.UpdatedAt,
		"active":     roe.IsActive(time.Now()),
	})
}

func (s *Server) taskRoEUpdate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	var req struct {
		Client    string `json:"client"`
		AuthRef   string `json:"auth_ref"`
		Approver  string `json:"approver"`
		Profile   string `json:"profile"`
		Notes     string `json:"notes"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	prof, ok := db.ValidRoEProfile(req.Profile)
	if !ok {
		writeErr(w, http.StatusBadRequest, "profile must be conservative, standard, or thorough")
		return
	}
	var exp *time.Time
	if raw := strings.TrimSpace(req.ExpiresAt); raw != "" {
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			// Accept YYYY-MM-DD date input from date pickers (end of day UTC).
			parsed, err = time.Parse("2006-01-02", raw)
			if err != nil {
				writeErr(w, http.StatusBadRequest, "expires_at must be RFC3339 or YYYY-MM-DD")
				return
			}
			parsed = parsed.Add(23*time.Hour + 59*time.Minute + 59*time.Second)
		}
		if !parsed.After(time.Now()) {
			writeErr(w, http.StatusBadRequest, "expires_at must be in the future")
			return
		}
		exp = &parsed
	}
	if strings.TrimSpace(req.AuthRef) != "" && exp == nil {
		writeErr(w, http.StatusBadRequest, "expires_at is required when auth_ref is set")
		return
	}
	saved, err := s.m.assets.UpsertTaskRoE(db.TaskRoE{
		TaskID:    id,
		Client:    req.Client,
		AuthRef:   req.AuthRef,
		Approver:  req.Approver,
		Profile:   prof,
		Notes:     req.Notes,
		ExpiresAt: exp,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if t := s.m.ResolveTask(r.PathValue("id")); t != nil && s.engine != nil {
		summary := "Updated RoE authorization (profile=" + saved.Profile + ")"
		if saved.AuthRef != "" {
			summary = "Updated RoE authorization: ref=" + saved.AuthRef + ", profile=" + saved.Profile
		}
		s.engine.emitActivity(t, db.Activity{Worker: "user", Kind: "note", Summary: summary, Detail: saved.Notes})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"task_id":    saved.TaskID,
		"client":     saved.Client,
		"auth_ref":   saved.AuthRef,
		"approver":   saved.Approver,
		"profile":    saved.Profile,
		"notes":      saved.Notes,
		"expires_at": saved.ExpiresAt,
		"updated_at": saved.UpdatedAt,
		"active":     saved.IsActive(time.Now()),
	})
}
