package priv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

const panelVhostID = "_llstack_panel"

var rePanelDomain = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\.[a-z0-9]{2,63}$`)

func readFileOptional(root *os.Root, name string) ([]byte, bool) {
	f, err := root.Open(name)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		return nil, false
	}
	return b, true
}

func restoreOrRemove(root *os.Root, name string, prev []byte, existed bool) {
	if !existed {
		_ = root.Remove(name)
		return
	}
	if f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644); err == nil {
		_, _ = f.Write(prev)
		_ = f.Close()
	}
}

type panelVhostApplyArgs struct {
	Domain       string `json:"domain"`
	PanelPort    int    `json:"panel_port"`
	ACMEWebroot  string `json:"acme_webroot"`
	CertPath     string `json:"cert_path"`
	KeyPath      string `json:"key_path"`
	HTTPSEnabled bool   `json:"https_enabled"`
	HSTSEnabled  bool   `json:"hsts_enabled"`
}

// runPanelVhostApply renders and atomically activates LiteHTTPD's protected reverse proxy
// vhost for the panel console itself (`_llstack_panel`), proxying strictly to 127.0.0.1:<panel_port>
// while preserving original Host, setting X-Forwarded-Proto/For, WebSocket support, and ACME webroot.
func runPanelVhostApply(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	var a panelVhostApplyArgs
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return nil, fmt.Errorf("panel.vhost_apply args: %w", err)
	}
	dom := strings.ToLower(strings.TrimSpace(a.Domain))
	if len(dom) > 253 || !rePanelDomain.MatchString(dom) {
		return nil, fmt.Errorf("invalid panel domain: %q", a.Domain)
	}
	if a.PanelPort < 1024 || a.PanelPort > 65535 {
		return nil, fmt.Errorf("invalid panel_port: %d", a.PanelPort)
	}
	acmeRoot := strings.TrimRight(strings.TrimSpace(a.ACMEWebroot), "/")
	if acmeRoot == "" {
		acmeRoot = "/srv/llstack/acme"
	}
	if !path.IsAbs(acmeRoot) || strings.Contains(acmeRoot, "..") || strings.ContainsAny(acmeRoot, " \t\r\n;\"'") {
		return nil, fmt.Errorf("invalid acme_webroot: %q", a.ACMEWebroot)
	}
	olsConfDir := "/usr/local/lsws/conf"
	if cfg != nil && cfg.olsConfPath != "" {
		olsConfDir = filepath.Dir(cfg.olsConfPath)
	}
	if a.HTTPSEnabled {
		if a.CertPath == "" || a.KeyPath == "" || strings.Contains(a.CertPath+a.KeyPath, "..") {
			return nil, fmt.Errorf("https_enabled requires valid cert_path and key_path")
		}
		cleanCerts := "/etc/llstack/certs"
		for _, p := range []string{a.CertPath, a.KeyPath} {
			cp := filepath.Clean(p)
			if !strings.HasPrefix(cp, cleanCerts+string(filepath.Separator)) {
				return nil, fmt.Errorf("panel cert path must reside under %s", cleanCerts)
			}
		}
	}

	vhContent := renderPanelVhostConf(dom, a.PanelPort, acmeRoot, a.CertPath, a.KeyPath, a.HTTPSEnabled, a.HSTSEnabled)
	mainContent := renderPanelMainConf(dom, acmeRoot, olsConfDir, a.CertPath, a.KeyPath, a.HTTPSEnabled)

	vhostDir := filepath.Join(olsConfDir, "vhosts", panelVhostID)
	if err := os.MkdirAll(vhostDir, 0o755); err != nil {
		return nil, fmt.Errorf("mkdir panel vhost dir: %w", err)
	}
	root, err := os.OpenRoot(vhostDir)
	if err != nil {
		return nil, fmt.Errorf("open panel vhost root: %w", err)
	}
	defer root.Close()

	prevVH, hadVH := readFileOptional(root, "vhconf.conf")
	prevMain, hadMain := readFileOptional(root, "main.conf")

	for name, body := range map[string]string{"vhconf.conf": vhContent, "main.conf": mainContent} {
		f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
		if err != nil {
			restoreOrRemove(root, "vhconf.conf", prevVH, hadVH)
			restoreOrRemove(root, "main.conf", prevMain, hadMain)
			return nil, fmt.Errorf("write %s: %w", name, err)
		}
		_, wErr := f.WriteString(body)
		cErr := f.Close()
		if wErr != nil || cErr != nil {
			restoreOrRemove(root, "vhconf.conf", prevVH, hadVH)
			restoreOrRemove(root, "main.conf", prevMain, hadMain)
			return nil, fmt.Errorf("flush %s: %v %v", name, wErr, cErr)
		}
	}

	// Test and gracefully reload LiteHTTPD if lshttpd binary is present on host.
	if _, err := os.Stat("/usr/local/lsws/bin/lshttpd"); err == nil {
		if out, err := exec.CommandContext(ctx, "/usr/local/lsws/bin/lshttpd", "-t").CombinedOutput(); err != nil {
			restoreOrRemove(root, "vhconf.conf", prevVH, hadVH)
			restoreOrRemove(root, "main.conf", prevMain, hadMain)
			return nil, fmt.Errorf("lshttpd -t failed (restored previous config): %w: %s", err, strings.TrimSpace(string(out)))
		}
		if out, err := exec.CommandContext(ctx, "/usr/bin/systemctl", "reload-or-restart", "lshttpd").CombinedOutput(); err != nil {
			restoreOrRemove(root, "vhconf.conf", prevVH, hadVH)
			restoreOrRemove(root, "main.conf", prevMain, hadMain)
			return nil, fmt.Errorf("lshttpd reload failed (restored previous config): %w: %s", err, strings.TrimSpace(string(out)))
		}
	}

	return map[string]any{
		"domain":        dom,
		"https_enabled": a.HTTPSEnabled,
		"vhost_dir":     filepath.ToSlash(vhostDir),
	}, nil
}

// runPanelVhostRemove removes the protected `_llstack_panel` reverse proxy vhost cleanly.
func runPanelVhostRemove(ctx context.Context, cfg *runtimeCfg, _ json.RawMessage) (map[string]any, error) {
	olsConfDir := "/usr/local/lsws/conf"
	if cfg != nil && cfg.olsConfPath != "" {
		olsConfDir = filepath.Dir(cfg.olsConfPath)
	}
	vhostDir := filepath.Join(olsConfDir, "vhosts", panelVhostID)
	if root, err := os.OpenRoot(vhostDir); err == nil {
		_ = root.Remove("vhconf.conf")
		_ = root.Remove("main.conf")
		root.Close()
	}
	if _, err := os.Stat("/usr/local/lsws/bin/lshttpd"); err == nil {
		_, _ = exec.CommandContext(ctx, "/usr/bin/systemctl", "reload-or-restart", "lshttpd").CombinedOutput()
	}
	return map[string]any{"removed": true}, nil
}

func renderPanelMainConf(domain, acmeRoot, olsConfDir, certPath, keyPath string, httpsOn bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "virtualHost %s {\n  vhRoot                   %s/\n  configFile               %s/vhosts/%s/vhconf.conf\n  allowSymbolLink          0\n  enableScript             0\n  restrained               1\n}\n\n",
		panelVhostID, acmeRoot, olsConfDir, panelVhostID)
	fmt.Fprintf(&b, "listener HTTP {\n  address                  *:80\n  secure                   0\n  map                      %s %s\n}\n",
		panelVhostID, domain)
	if httpsOn && certPath != "" && keyPath != "" {
		fmt.Fprintf(&b, "\nlistener HTTPS {\n  address                  *:443\n  secure                   1\n  keyFile                  %s\n  certFile                 %s\n  certChain                1\n  sslProtocol              24\n  enableECDHE              1\n  renegProtection          1\n  map                      %s %s\n}\n",
			keyPath, certPath, panelVhostID, domain)
	}
	return b.String()
}

func renderPanelVhostConf(domain string, panelPort int, acmeWebroot, certPath, keyPath string, httpsOn, hstsOn bool) string {
	var b strings.Builder
	b.WriteString("# Managed by LLStack Panel — protected internal console reverse proxy vhost.\n")
	fmt.Fprintf(&b, "docRoot                   %s/\n", acmeWebroot)
	fmt.Fprintf(&b, "vhDomain                  %s\n", domain)
	b.WriteString("enableGzip                1\n\n")
	fmt.Fprintf(&b, "extprocessor llstack_panel_backend {\n  type                    proxy\n  address                 127.0.0.1:%d\n  maxConns                200\n  initTimeout             60\n  retryTimeout            0\n  respBuffer              0\n}\n\n", panelPort)

	if httpsOn {
		b.WriteString("rewrite {\n  enable                  1\n  rules                   <<<END_rules\nRewriteCond %{HTTPS} !=on\nRewriteCond %{REQUEST_URI} !^/\\.well-known/acme-challenge/\nRewriteRule ^(.*)$ https://%{HTTP_HOST}$1 [R=301,L]\nEND_rules\n}\n\n")
	}

	fmt.Fprintf(&b, "context /.well-known/acme-challenge/ {\n  type                    NULL\n  location                %s/\n  allowBrowse             1\n}\n\n", acmeWebroot)

	b.WriteString("context / {\n  type                    proxy\n  handler                 llstack_panel_backend\n  addDefaultCharset       off\n")
	b.WriteString("  extraHeaders            <<<END_headers\n")
	b.WriteString("set X-Forwarded-For $remote_addr\n")
	if httpsOn {
		b.WriteString("set X-Forwarded-Proto https\n")
		if hstsOn {
			b.WriteString("set Strict-Transport-Security max-age=31536000\n")
		}
	} else {
		b.WriteString("set X-Forwarded-Proto http\n")
	}
	b.WriteString("END_headers\n")
	b.WriteString("}\n\n")

	fmt.Fprintf(&b, "vhWebsocket llstack_panel_ws {\n  uri                     /api/v1/sites/\n  address                 127.0.0.1:%d\n}\n", panelPort)

	if httpsOn && certPath != "" && keyPath != "" {
		fmt.Fprintf(&b, "\nvhssl {\n  keyFile                 %s\n  certFile                %s\n  certChain               1\n  sslProtocol             24\n  enableECDHE             1\n  renegProtection         1\n  sslSessionCache         1\n  enableSpdy              15\n}\n", keyPath, certPath)
	}
	return b.String()
}
