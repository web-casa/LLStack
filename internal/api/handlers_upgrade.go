package api

import (
	"net/http"
	"os"
	"path/filepath"

	"github.com/web-casa/llstack-panel/internal/upgrade"
)

// GET /api/v1/upgrade/status (strict admin only)
// Reports current panel binary version/commit and any persisted atomic RPM upgrade state.
func (s *Server) handleUpgradeStatus(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireStrictAdmin(w, r); !ok {
		return
	}

	resp := map[string]any{
		"version":        s.deps.Version,
		"commit":         s.deps.Commit,
		"source_url":     s.deps.SourceURL,
		"state":          "idle",
		"needs_recovery": false,
		"cli_command":    "sudo llstack-ctl upgrade --from-repo",
	}

	stateFile := filepath.Join(upgrade.DefaultStateDir, "state.json")
	if _, err := os.Stat(stateFile); err == nil {
		if st, loadErr := upgrade.LoadState(stateFile, false); loadErr == nil {
			resp["state"] = st.Phase
			resp["needs_recovery"] = upgrade.NeedsRecovery(st)
			resp["target_rpms"] = st.TargetRPMs
			resp["started_at"] = st.StartedAt
			resp["updated_at"] = st.UpdatedAt
			resp["last_error"] = st.Error
			resp["state_dir"] = upgrade.DefaultStateDir
		}
	}

	writeJSON(w, http.StatusOK, resp)
}

// GET /api/v1/upgrade/check (strict admin only)
// Queries llstack-priv's read-only dnf check-update helper for signed RPM updates.
func (s *Server) handleUpgradeCheck(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireStrictAdmin(w, r); !ok {
		return
	}
	if s.deps.Priv == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"supported":        false,
			"update_available": false,
			"current_version":  s.deps.Version,
			"reason":           "privileged helper unavailable in current runtime",
		})
		return
	}

	data, err := s.deps.Priv.Call(r.Context(), "upgrade.check", nil)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "upgrade check failed: "+err.Error())
		return
	}
	if data == nil {
		data = map[string]any{}
	}
	data["current_version"] = s.deps.Version
	writeJSON(w, http.StatusOK, data)
}
