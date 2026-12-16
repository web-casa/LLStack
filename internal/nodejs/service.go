package nodejs

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/web-casa/llstack-panel/internal/privclient"
	"github.com/web-casa/llstack-panel/internal/store"
)

// Dedicated managed Node.js port range (29000–29999):
// - Zero collisions with EL9/EL10 SELinux targeted portcon labels (below 32768 ephemeral range);
// - Automatically excludes all privileged/system/panel/DB ports (22, 80, 443, 3306, 5432, 6379, 7080, 8080);
// - Matches the dedicated SELinux llstack_node_port_t label for least-privilege LiteHTTPD proxy connect.
const (
	MinNodePort = 29000
	MaxNodePort = 29999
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
	// Strictly matches ols.reProxyName so rendered LiteHTTPD extprocessor blocks never fail validation.
	reAppName     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,31}$`)
	reAppPath     = regexp.MustCompile(`^/[a-zA-Z0-9/_.-]{0,127}$`)
	reNodeVersion = regexp.MustCompile(`^[0-9]{1,2}(\.[0-9]{1,3}){0,2}$`)
	reStartup     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._/:=@+, -]{0,255}$`)
	reEnvKey      = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
)

// ValidateApp validates user-supplied Node.js app parameters before persisting or deploying.
func ValidateApp(app *store.NodeApp) (map[string]string, error) {
	if !reAppName.MatchString(app.AppName) {
		return nil, fmt.Errorf("invalid app_name: must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,31}$ (no spaces, max 32 chars)")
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
	if app.Port < MinNodePort || app.Port > MaxNodePort {
		return nil, fmt.Errorf("invalid port: must be within dedicated Node.js range %d..%d", MinNodePort, MaxNodePort)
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

// WaitPortReady polls 127.0.0.1:<port> until the newly started Node.js process accepts TCP
// connections or timeout elapses, preventing LiteHTTPD loopback health probes from racing startup.
func (s *Service) WaitPortReady(ctx context.Context, port int, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	deadline := time.Now().Add(timeout)
	d := net.Dialer{Timeout: 400 * time.Millisecond}
	for {
		conn, err := d.DialContext(ctx, "tcp", addr)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("node app on %s did not become ready within %s: %w", addr, timeout, err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
}
