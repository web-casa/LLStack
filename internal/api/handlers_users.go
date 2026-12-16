package api

import (
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/web-casa/llstack-panel/internal/auth"
	"github.com/web-casa/llstack-panel/internal/store"
)

var reValidUsername = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,31}$`)

func (s *Server) handleUsersList(w http.ResponseWriter, r *http.Request) {
	_, role, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	if role != "admin" {
		writeErr(w, http.StatusForbidden, "access denied")
		return
	}

	users, err := s.deps.Store.ListUsers(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	for i := range users {
		users[i].PasswordHash = ""
	}
	writeJSON(w, http.StatusOK, users)
}

func (s *Server) handleUserCreate(w http.ResponseWriter, r *http.Request) {
	_, role, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	if role != "admin" {
		writeErr(w, http.StatusForbidden, "access denied")
		return
	}

	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if !decodeBody(w, r, &req) {
		return
	}

	req.Username = strings.TrimSpace(req.Username)
	if !reValidUsername.MatchString(req.Username) {
		writeErr(w, http.StatusBadRequest, "invalid username (1..32 chars: letters, digits, _, ., -)")
		return
	}
	if len(req.Password) < 12 || len(req.Password) > 128 {
		writeErr(w, http.StatusBadRequest, "password must be 12..128 characters")
		return
	}

	if req.Role == "" {
		req.Role = "user"
	}
	if req.Role != "admin" && req.Role != "user" {
		writeErr(w, http.StatusBadRequest, "invalid role")
		return
	}

	roleID, err := s.deps.Store.GetRoleIDByName(r.Context(), req.Role)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid role")
		return
	}

	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "password hashing failed")
		return
	}

	newUser := store.User{
		Username:           req.Username,
		PasswordHash:       hash,
		RoleID:             roleID,
		MustChangePassword: true,
		Status:             "active",
	}
	if _, err := s.deps.Store.InsertUser(r.Context(), newUser); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	writeJSON(w, http.StatusCreated, map[string]string{"status": "ok"})
}

func (s *Server) handleUserDelete(w http.ResponseWriter, r *http.Request) {
	me, role, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	if role != "admin" {
		writeErr(w, http.StatusForbidden, "access denied")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid user id")
		return
	}
	if id == me.ID {
		writeErr(w, http.StatusBadRequest, "cannot delete active admin user")
		return
	}
	if err := s.deps.Store.DeleteUser(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}
