package server

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"golang.org/x/crypto/bcrypt"
)

func (s *Server) usersList(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	users, err := pg.ListApprovalUsers()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"users":       users,
		"strict_rbac": strictRBACEnabled(),
	})
}

func (s *Server) usersCreate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	uName := strings.TrimSpace(req.Username)
	if uName == "" || strings.EqualFold(uName, "ARTEX") {
		writeErr(w, http.StatusBadRequest, "username is required and cannot be reserved 'ARTEX'")
		return
	}
	if msg := validatePassword(req.Password); msg != "" {
		writeErr(w, http.StatusBadRequest, msg)
		return
	}
	role, ok := db.ValidAuthRole(req.Role)
	if !ok {
		writeErr(w, http.StatusBadRequest, "role must be admin, operator, approver, or viewer")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to hash password")
		return
	}
	u, err := pg.CreateApprovalUser(uName, string(hash), role)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	_ = pg.RecordRoEAudit(r.Context(), db.RoEAuditEntry{
		TaskID: 0,
		Actor:  authActorFromCtx(r.Context()),
		Action: "user_create",
		Note:   "created RBAC user " + u.Username + " role=" + u.Role,
	})
	writeJSON(w, http.StatusCreated, u)
}

func (s *Server) usersPatch(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid user id")
		return
	}
	var req struct {
		Role     *string `json:"role"`
		Disabled *bool   `json:"disabled"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	if req.Role != nil {
		norm, ok := db.ValidAuthRole(*req.Role)
		if !ok {
			writeErr(w, http.StatusBadRequest, "role must be admin, operator, approver, or viewer")
			return
		}
		req.Role = &norm
	}
	u, err := pg.UpdateApprovalUser(id, req.Role, req.Disabled)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if u == nil {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
	_ = pg.RecordRoEAudit(r.Context(), db.RoEAuditEntry{
		TaskID: 0,
		Actor:  authActorFromCtx(r.Context()),
		Action: "user_update",
		Note:   "updated RBAC user " + u.Username + " role=" + u.Role + " disabled=" + strconv.FormatBool(u.Disabled),
	})
	writeJSON(w, http.StatusOK, u)
}

func (s *Server) roeAuditList(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, _ := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("task_id")), 10, 64)
	limit, _ := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("limit")))
	rows, err := pg.ListRoEAudit(taskID, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": rows})
}
