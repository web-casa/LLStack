package api

import (
	"errors"
	"net/http"

	"github.com/web-casa/llstack-panel/internal/auth"
	"github.com/web-casa/llstack-panel/internal/nodejs"
	"github.com/web-casa/llstack-panel/internal/store"
)

func (s *Server) handleNodeAppsList(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	siteID := r.PathValue("id")

	apps, err := s.deps.Store.ListNodeApps(r.Context(), siteID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, apps)
}

func (s *Server) handleNodeAppCreate(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	siteID := r.PathValue("id")

	var req struct {
		AppName       string `json:"app_name"`
		AppPath       string `json:"app_path"`
		StartupScript string `json:"startup_script"`
		Port          int    `json:"port"`
		NodeVersion   string `json:"node_version"`
		EnvVars       string `json:"env_vars"`
	}
	if !decodeBody(w, r, &req) {
		return
	}

	app := &store.NodeApp{
		ID:            auth.NewRequestID(),
		SiteID:        siteID,
		AppName:       req.AppName,
		AppPath:       req.AppPath,
		StartupScript: req.StartupScript,
		Port:          req.Port,
		NodeVersion:   req.NodeVersion,
		EnvVars:       req.EnvVars,
		Status:        "active",
	}
	if app.EnvVars == "" {
		app.EnvVars = "{}"
	}
	if _, err := nodejs.ValidateApp(app); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.deps.Store.InsertNodeApp(r.Context(), app); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	if err := s.deps.Nodejs.DeployService(r.Context(), app); err != nil {
		_ = s.deps.Store.UpdateNodeAppStatus(r.Context(), app.ID, "failed")
		writeErr(w, http.StatusInternalServerError, "Failed to deploy systemd service: "+err.Error())
		return
	}

	writeJSON(w, http.StatusOK, app)
}

func (s *Server) handleNodeAppDelete(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	siteID := r.PathValue("id")
	appID := r.PathValue("appId")

	app, err := s.deps.Store.GetNodeApp(r.Context(), siteID, appID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if app == nil {
		writeErr(w, http.StatusNotFound, "node app not found")
		return
	}

	if err := s.deps.Nodejs.RemoveService(r.Context(), siteID, appID); err != nil {
		writeErr(w, http.StatusInternalServerError, "Failed to remove systemd service: "+err.Error())
		return
	}

	if err := s.deps.Store.DeleteNodeApp(r.Context(), siteID, appID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "node app not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleNodeAppRestart(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	siteID := r.PathValue("id")
	appID := r.PathValue("appId")

	app, err := s.deps.Store.GetNodeApp(r.Context(), siteID, appID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if app == nil {
		writeErr(w, http.StatusNotFound, "node app not found")
		return
	}

	if err := s.deps.Nodejs.DeployService(r.Context(), app); err != nil {
		writeErr(w, http.StatusInternalServerError, "Failed to restart systemd service: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
