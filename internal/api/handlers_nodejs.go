package api

import (
	"context"
	"errors"
	"net/http"
	"time"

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
		Status:        "pending",
	}
	if app.EnvVars == "" {
		app.EnvVars = "{}"
	}
	if _, err := nodejs.ValidateApp(app); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	// Enforce global port uniqueness before persisting so cross-tenant apps can never share a localhost port.
	if existing, err := s.deps.Store.GetNodeAppByPort(r.Context(), app.Port); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	} else if existing != nil {
		writeErr(w, http.StatusConflict, "port is already assigned to another Node.js app")
		return
	}

	if err := s.deps.Store.InsertNodeApp(r.Context(), app); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}

	cleanupFailed := func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = s.deps.Nodejs.RemoveService(cleanCtx, siteID, app.ID)
		_ = s.deps.Store.DeleteNodeApp(cleanCtx, siteID, app.ID)
	}

	if err := s.deps.Nodejs.DeployService(r.Context(), app); err != nil {
		cleanupFailed()
		writeErr(w, http.StatusInternalServerError, "Failed to deploy systemd service: "+err.Error())
		return
	}

	// Wait for the Node.js process to accept TCP connections on 127.0.0.1:<port> before updating
	// LiteHTTPD vhost so the loopback health check does not race slow app startup.
	if err := s.deps.Nodejs.WaitPortReady(r.Context(), app.Port, 15*time.Second); err != nil {
		cleanupFailed()
		writeErr(w, http.StatusBadGateway, "Node.js app failed to bind configured port: "+err.Error())
		return
	}

	if err := s.deps.Store.UpdateNodeAppStatus(r.Context(), app.ID, "active"); err != nil {
		cleanupFailed()
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	app.Status = "active"

	if s.deps.Sites != nil {
		if err := s.deps.Sites.ReconcileVhost(r.Context(), siteID); err != nil {
			cleanupFailed()
			writeErr(w, http.StatusInternalServerError, "Failed to apply LiteHTTPD reverse proxy: "+err.Error())
			return
		}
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

	// Remove DB entry and reconcile LiteHTTPD vhost FIRST so LiteHTTPD never holds a dangling proxy
	// to a stopped unit; if vhost reconcile fails, restore the DB row cleanly.
	if err := s.deps.Store.DeleteNodeApp(r.Context(), siteID, appID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "node app not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	if s.deps.Sites != nil {
		if err := s.deps.Sites.ReconcileVhost(r.Context(), siteID); err != nil {
			restoreCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			_ = s.deps.Store.InsertNodeApp(restoreCtx, app)
			cancel()
			writeErr(w, http.StatusInternalServerError, "Failed to update LiteHTTPD vhost after delete: "+err.Error())
			return
		}
	}

	cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 20*time.Second)
	defer cancel()
	if err := s.deps.Nodejs.RemoveService(cleanCtx, siteID, appID); err != nil {
		writeErr(w, http.StatusInternalServerError, "Failed to remove systemd service: "+err.Error())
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
	if err := s.deps.Nodejs.WaitPortReady(r.Context(), app.Port, 15*time.Second); err != nil {
		writeErr(w, http.StatusBadGateway, "Node.js app failed to become ready after restart: "+err.Error())
		return
	}
	if s.deps.Sites != nil {
		if err := s.deps.Sites.ReconcileVhost(r.Context(), siteID); err != nil {
			writeErr(w, http.StatusInternalServerError, "Failed to reconcile LiteHTTPD vhost: "+err.Error())
			return
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
