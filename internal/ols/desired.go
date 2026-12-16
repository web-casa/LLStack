package ols

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"

	"github.com/web-casa/llstack-panel/internal/store"
)

// DefaultFallbackPHPVersion is used when rendering vhosts for non-PHP sites (e.g. Node.js-only)
// whose DB record has no php_version_id set, keeping Vhost.Validate satisfied cleanly.
const DefaultFallbackPHPVersion = "8.5"

// DesiredVhostOptions configures the single source-of-truth vhost builder shared across
// site.Manager, php.Service, ssl.Service, and drift.Scanner/Repairer.
type DesiredVhostOptions struct {
	CertsRoot         string
	ACMEWebroot       string
	PHPVersionOverride string
	// RequireCertFiles checks os.Stat on fullchain.pem & privkey.pem before enabling SSL
	// (used by drift scanner/repair so missing files do not break repair loops).
	RequireCertFiles bool
}

// BuildDesiredVhost constructs a complete, deterministic ols.Vhost from SQLite desired state,
// preserving domains/aliases, SSL/TLSRedirect, WAF/Gzip flags, ACMEWebroot, and active Node.js ProxyApps.
func BuildDesiredVhost(
	st *store.Site,
	domains []store.Domain,
	phpVersion string,
	nodeApps []store.NodeApp,
	opts DesiredVhostOptions,
) Vhost {
	aliases := []string{}
	sslOn := false
	mainDomain := st.Name
	for _, d := range domains {
		if d.Kind == "alias" {
			aliases = append(aliases, d.Domain)
		}
		if d.Kind == "main" {
			if d.Domain != "" {
				mainDomain = d.Domain
			}
			sslOn = d.SSLenabled == 1
		}
	}

	var flags struct {
		WAFEnabled  bool  `json:"waf_enabled"`
		EnableGzip  bool  `json:"enable_gzip"`
		TLSRedirect *bool `json:"tls_redirect"`
	}
	if st.FeatureFlags != "" {
		_ = json.Unmarshal([]byte(st.FeatureFlags), &flags)
	}

	ver := opts.PHPVersionOverride
	if ver == "" {
		ver = phpVersion
	}
	if ver == "" || !SupportedPHP[ver] {
		ver = DefaultFallbackPHPVersion
	}

	acmeRoot := opts.ACMEWebroot
	if acmeRoot == "" {
		acmeRoot = DefaultACMEWebroot
	}

	var proxyApps []ProxyApp
	for _, app := range nodeApps {
		if app.Status == "active" && app.Port > 0 {
			proxyApps = append(proxyApps, ProxyApp{
				Name: app.AppName,
				Path: app.AppPath,
				Port: app.Port,
			})
		}
	}

	v := Vhost{
		SiteID:      st.ID,
		Domain:      mainDomain,
		Aliases:     aliases,
		PHPVersion:  ver,
		IndexFiles:  []string{"index.php", "index.html"},
		WAF:         flags.WAFEnabled,
		EnableGzip:  flags.EnableGzip,
		ProxyApps:   proxyApps,
		ACMEWebroot: acmeRoot,
	}

	if sslOn && mainDomain != "" && opts.CertsRoot != "" {
		certPath := filepath.Join(opts.CertsRoot, mainDomain, "fullchain.pem")
		keyPath := filepath.Join(opts.CertsRoot, mainDomain, "privkey.pem")
		includeSSL := true
		if opts.RequireCertFiles {
			if _, err1 := os.Stat(certPath); err1 != nil {
				includeSSL = false
			} else if _, err2 := os.Stat(keyPath); err2 != nil {
				includeSSL = false
			}
		}
		if includeSSL {
			v.SSL = &SSLConfig{
				CertPath: filepath.ToSlash(certPath),
				KeyPath:  filepath.ToSlash(keyPath),
			}
			v.TLSRedirect = true
			if flags.TLSRedirect != nil {
				v.TLSRedirect = *flags.TLSRedirect
			}
		}
	}
	return v
}

// BuildDesiredVhostFromStore loads all site metadata from SQLite and builds the complete ols.Vhost.
func BuildDesiredVhostFromStore(ctx context.Context, db *store.Store, st *store.Site, opts DesiredVhostOptions) (Vhost, error) {
	domains, err := db.ListDomainsBySite(ctx, st.ID)
	if err != nil {
		return Vhost{}, err
	}
	var phpVersion string
	if opts.PHPVersionOverride == "" && st.PHPVersionID.Valid {
		phpVersion, err = db.GetPHPVersion(ctx, st.PHPVersionID.Int64)
		if err != nil {
			return Vhost{}, err
		}
	}
	nodeApps, err := db.ListNodeApps(ctx, st.ID)
	if err != nil {
		return Vhost{}, err
	}
	return BuildDesiredVhost(st, domains, phpVersion, nodeApps, opts), nil
}

// SiteLockMap serializes read-build-apply vhost reconciliations per siteID across
// site.Manager, ssl.Service, php.Service, and drift.Repairer to prevent lost updates.
type SiteLockMap struct {
	mu    sync.Mutex
	locks map[string]*sync.Mutex
}

// NewSiteLockMap returns an initialized per-site mutex coordinator.
func NewSiteLockMap() *SiteLockMap {
	return &SiteLockMap{locks: make(map[string]*sync.Mutex)}
}

// Lock acquires the per-site mutex and returns its unlock closure.
func (m *SiteLockMap) Lock(siteID string) func() {
	if m == nil {
		return func() {}
	}
	m.mu.Lock()
	sm, ok := m.locks[siteID]
	if !ok {
		sm = &sync.Mutex{}
		m.locks[siteID] = sm
	}
	m.mu.Unlock()
	sm.Lock()
	return sm.Unlock
}
