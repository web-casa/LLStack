package nodejs

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/web-casa/llstack-panel/internal/privclient"
	"github.com/web-casa/llstack-panel/internal/store"
)

type Dependencies struct {
	Store *store.Store
	Priv  *privclient.Client
}

type Service struct {
	deps Dependencies
}

func NewService(deps Dependencies) *Service {
	return &Service{deps: deps}
}

var (
	reAppName     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._ -]{0,63}$`)
	reAppPath     = regexp.MustCompile(`^/[a-zA-Z0-9/_.-]{0,127}$`)
	reNodeVersion = regexp.MustCompile(`^[0-9]{1,2}(\.[0-9]{1,3}){0,2}$`)
	reStartup     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._/:=@+, -]{0,255}$`)
	reEnvKey      = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
)

// ValidateApp validates user-supplied Node.js app parameters before persisting or deploying.
func ValidateApp(app *store.NodeApp) (map[string]string, error) {
	if !reAppName.MatchString(app.AppName) {
		return nil, fmt.Errorf("invalid app_name: must match ^[a-zA-Z0-9][a-zA-Z0-9._ -]{0,63}$")
	}
	if strings.Contains(app.AppPath, "..") {
		return nil, fmt.Errorf("invalid app_path: %q", app.AppPath)
	}
	cleanPath := path.Clean("/" + app.AppPath)
	if !reAppPath.MatchString(cleanPath) {
		return nil, fmt.Errorf("invalid app_path: %q", app.AppPath)
	}
	app.AppPath = cleanPath
	if !reNodeVersion.MatchString(app.NodeVersion) {
		return nil, fmt.Errorf("invalid node_version: %q", app.NodeVersion)
	}
	if app.Port < 1024 || app.Port > 65535 {
		return nil, fmt.Errorf("invalid port: must be 1024..65535")
	}
	startup := strings.TrimSpace(app.StartupScript)
	if !reStartup.MatchString(startup) {
		return nil, fmt.Errorf("invalid startup_script: unsafe characters or empty")
	}
	app.StartupScript = startup

	env := map[string]string{}
	if app.EnvVars != "" {
		if err := json.Unmarshal([]byte(app.EnvVars), &env); err != nil {
			return nil, fmt.Errorf("invalid env_vars JSON: %w", err)
		}
	}
	if len(env) > 64 {
		return nil, fmt.Errorf("too many env_vars (max 64)")
	}
	for k, v := range env {
		if !reEnvKey.MatchString(k) {
			return nil, fmt.Errorf("invalid env key %q", k)
		}
		if len(v) > 1024 || strings.ContainsAny(v, "\r\n\x00%") {
			return nil, fmt.Errorf("invalid env value for %q", k)
		}
	}
	return env, nil
}

// DeployService passes validated structured app fields to the privileged helper,
// which constructs and hardens the systemd unit directly.
func (s *Service) DeployService(ctx context.Context, app *store.NodeApp) error {
	env, err := ValidateApp(app)
	if err != nil {
		return err
	}
	req := map[string]any{
		"site":           app.SiteID,
		"app_id":         app.ID,
		"app_name":       app.AppName,
		"app_path":       app.AppPath,
		"startup_script": app.StartupScript,
		"port":           app.Port,
		"node_version":   app.NodeVersion,
		"env_vars":       env,
	}
	_, err = s.deps.Priv.Call(ctx, "node.apply", req)
	return err
}

func (s *Service) RemoveService(ctx context.Context, siteID, appID string) error {
	req := map[string]any{
		"site":   siteID,
		"app_id": appID,
	}
	_, err := s.deps.Priv.Call(ctx, "node.remove", req)
	return err
}
