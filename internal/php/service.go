// Package php, PHP sürüm envanterini, site başına sürüm geçişini ve
// doğrulamalı php.ini yönetimini sağlar (ROADMAP W6).
package php

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/failpoint"
	"github.com/web-casa/llstack-panel/internal/ols"
	"github.com/web-casa/llstack-panel/internal/store"
)

// privOps, php paketinin priv helper işlemleri.
type privOps interface {
	DetectPHP(ctx context.Context) (map[string]bool, error)
	InstallIni(ctx context.Context, siteID, content string) error
	ReadIni(ctx context.Context, siteID string) (string, error)
	LsphpApply(ctx context.Context, siteID, phpVersion string) error
	VerifyIni(ctx context.Context, siteID, phpVersion string) (map[string]any, error)
}

// vhostApplier, vhost uygulama (ols.Pipeline — rollback güvenceli).
type vhostApplier interface {
	Apply(ctx context.Context, v ols.Vhost) error
}

// Service, PHP yönetim servisi.
type Service struct {
	store     *store.Store
	priv      privOps
	vhost     vhostApplier
	audit     *audit.Service
	sitesRoot string
	certsRoot string
}

// NewService, Service oluşturur.
func NewService(st *store.Store, p privOps, v vhostApplier, au *audit.Service, sitesRoot, certsRoot string) *Service {
	return &Service{store: st, priv: p, vhost: v, audit: au, sitesRoot: sitesRoot, certsRoot: certsRoot}
}

// VersionInfo represents a PHP runtime entry enriched with REMI EL9/EL10 matrix metadata.
type VersionInfo struct {
	Version         string `json:"version"`
	BinaryPath      string `json:"binary_path"`
	Status          string `json:"status"`
	Installed       bool   `json:"installed"`
	Recommended     bool   `json:"recommended"`
	EOL             bool   `json:"eol"`
	HiddenByDefault bool   `json:"hidden_by_default"`
	RemiPackage     string `json:"remi_package"`
	SupportNote     string `json:"support_note"`
}

// ListVersions merges DB-registered PHP versions with live php.detect results and
// the canonical REMI PHP 8.0–8.6 matrix (default recommended 8.5; EOL 8.0–8.2 flagged).
func (s *Service) ListVersions(ctx context.Context) ([]VersionInfo, error) {
	rows, err := s.store.ListPHPVersions(ctx)
	if err != nil {
		return nil, err
	}
	detected, err := s.priv.DetectPHP(ctx)
	if err != nil {
		return nil, fmt.Errorf("php.detect: %w", err)
	}
	byVer := map[string]store.PHPVersion{}
	for _, r := range rows {
		byVer[r.Version] = r
	}
	out := make([]VersionInfo, 0, len(Matrix))
	seen := map[string]bool{}
	for _, spec := range Matrix {
		seen[spec.Version] = true
		binPath := spec.RemiBinary
		status := "available"
		if spec.EOL {
			status = "eol"
		}
		if r, ok := byVer[spec.Version]; ok {
			if r.BinaryPath != "" {
				binPath = r.BinaryPath
			}
			if r.Status != "" {
				status = r.Status
			}
		}
		out = append(out, VersionInfo{
			Version:         spec.Version,
			BinaryPath:      binPath,
			Status:          status,
			Installed:       detected[spec.Version],
			Recommended:     spec.Recommended,
			EOL:             spec.EOL,
			HiddenByDefault: spec.HiddenByDefault,
			RemiPackage:     spec.RemiPackage,
			SupportNote:     spec.SupportNote,
		})
	}
	for _, r := range rows {
		if seen[r.Version] {
			continue
		}
		out = append(out, VersionInfo{
			Version:    r.Version,
			BinaryPath: r.BinaryPath,
			Status:     r.Status,
			Installed:  detected[r.Version],
		})
	}
	return out, nil
}

// SyncVersions detects installed REMI/OLS lsphp binaries via llstack-priv and
// upserts every installed version into php_versions so site creation works out-of-the-box.
func (s *Service) SyncVersions(ctx context.Context) ([]string, error) {
	detected, err := s.priv.DetectPHP(ctx)
	if err != nil {
		return nil, fmt.Errorf("php.detect: %w", err)
	}
	var installed []string
	for ver, ok := range detected {
		if !ok {
			continue
		}
		compact := strings.ReplaceAll(ver, ".", "")
		binPath := "/opt/remi/php" + compact + "/root/usr/bin/lsphp"
		if err := s.store.UpsertPHPVersion(ctx, ver, binPath); err != nil {
			return nil, err
		}
		installed = append(installed, ver)
	}
	sort.Strings(installed)
	return installed, nil
}

// SwitchVersion, bir sitenin PHP sürümünü değiştirir.
//
// Felsefe (ARCHITECTURE §5): SQLite desired state ÖNCE güncellenir,
// sistem sonra yakınsar. Vhost uygulaması rollback güvenceli pipeline
// üzerindendir; uygulama başarısız olursa desired state korunur ve bir
// sonraki drift taraması/Repair ile yeniden denenebilir — site asla
// yarım durumda kalmaz.
func (s *Service) SwitchVersion(ctx context.Context, siteID, version string) error {
	if !ols.SupportedPHP[version] {
		return fmt.Errorf("desteklenmeyen PHP sürümü: %q", version)
	}
	st, err := s.store.GetSite(ctx, siteID)
	if err != nil {
		return err
	}
	if st == nil {
		return fmt.Errorf("site yok: %s", siteID)
	}
	phpID, err := s.store.GetPHPVersionID(ctx, version)
	if err != nil {
		return err
	}

	// Desired state: sites.php_version_id + php_pools.
	if err := s.store.SetSitePHPVersion(ctx, siteID, phpID); err != nil {
		return err
	}
	_, settings, ok, err := s.store.GetPHPool(ctx, siteID)
	if err != nil {
		return err
	}
	if !ok {
		settings = `{}`
	}
	if err := s.store.UpsertPHPool(ctx, siteID, phpID, settings); err != nil {
		return err
	}

	// Restart per-site systemd LSAPI worker on the new PHP version before vhost apply.
	if err := failpoint.Hit("php.switch.lsphp_apply"); err != nil {
		return fmt.Errorf("lsphp.apply: %w (desired state preserved; retry via Repair)", err)
	}
	if err := s.priv.LsphpApply(ctx, siteID, version); err != nil {
		return fmt.Errorf("lsphp.apply: %w (desired state korundu; Repair ile yinelenebilir)", err)
	}

	// Sistem yakınsar.
	v, err := s.buildVhost(ctx, st, version)
	if err != nil {
		return err
	}
	if err := failpoint.Hit("php.switch.vhost_apply"); err != nil {
		return fmt.Errorf("vhost apply failed: %w (desired state preserved; retry via Repair)", err)
	}
	if err := s.vhost.Apply(ctx, v); err != nil {
		return fmt.Errorf("vhost uygulanamadı: %w (desired state korundu; Repair ile yinelenebilir)", err)
	}

	s.audit.Write(ctx, audit.Event{
		Action: "php.switch", Target: siteID, Result: "success",
		Extra: map[string]any{"version": version},
	})
	return nil
}

// SetIni, site php.ini ayarlarını doğrular, normalize eder ve uygular.
func (s *Service) SetIni(ctx context.Context, siteID string, settings map[string]string) error {
	st, err := s.store.GetSite(ctx, siteID)
	if err != nil {
		return err
	}
	if st == nil {
		return fmt.Errorf("site yok: %s", siteID)
	}
	norm, err := ValidateSettings(settings)
	if err != nil {
		return err
	}
	content := RenderIni(norm)
	if err := s.priv.InstallIni(ctx, siteID, content); err != nil {
		return fmt.Errorf("install php.ini: %w", err)
	}
	settingsJSON, err := json.Marshal(norm)
	if err != nil {
		return err
	}
	if err := s.store.UpdatePHPoolSettings(ctx, siteID, string(settingsJSON)); err != nil {
		return err
	}
	s.audit.Write(ctx, audit.Event{Action: "php.ini.update", Target: siteID, Result: "success"})
	return nil
}

// SyncSiteVhost rebuilds and applies the site's LiteHTTPD vhost from current SQLite metadata
// (preserving domains, SSL, WAF, gzip, and Node.js proxy apps) and triggers a reload.
func (s *Service) SyncSiteVhost(ctx context.Context, siteID string) error {
	st, err := s.store.GetSite(ctx, siteID)
	if err != nil {
		return err
	}
	if st == nil {
		return store.ErrNotFound
	}
	ver := DefaultRecommendedVersion
	if st.PHPVersionID.Valid {
		v, err := s.store.GetPHPVersion(ctx, st.PHPVersionID.Int64)
		if err != nil {
			return fmt.Errorf("resolve site php version: %w", err)
		}
		if v != "" {
			ver = v
		}
	}
	vhost, err := s.buildVhost(ctx, st, ver)
	if err != nil {
		return fmt.Errorf("build vhost: %w", err)
	}
	if err := s.vhost.Apply(ctx, vhost); err != nil {
		return fmt.Errorf("apply vhost: %w", err)
	}
	return nil
}

// GetIni, site php.ini içeriğini döndürür (editör için).
func (s *Service) GetIni(ctx context.Context, siteID string) (string, error) {
	return s.priv.ReadIni(ctx, siteID)
}

// VerifySiteIni executes the site's actual lsphp binary under www-<site> to read
// effective runtime php.ini settings (open_basedir, memory_limit, session_save_path, etc.).
func (s *Service) VerifySiteIni(ctx context.Context, siteID string) (map[string]any, error) {
	st, err := s.store.GetSite(ctx, siteID)
	if err != nil {
		return nil, err
	}
	if st == nil {
		return nil, fmt.Errorf("site yok: %s", siteID)
	}
	ver := DefaultRecommendedVersion
	if st.PHPVersionID.Valid {
		v, err := s.store.GetPHPVersion(ctx, st.PHPVersionID.Int64)
		if err != nil {
			return nil, fmt.Errorf("resolve site php version: %w", err)
		}
		if v == "" {
			return nil, fmt.Errorf("site %s references missing php_version_id %d", siteID, st.PHPVersionID.Int64)
		}
		ver = v
	}
	res, err := s.priv.VerifyIni(ctx, siteID, ver)
	if err != nil {
		return nil, err
	}
	if s.audit != nil {
		s.audit.Write(ctx, audit.Event{
			Action: "php.verify_ini",
			Target: siteID,
			Extra:  map[string]any{"php_version": ver, "binary": res["binary"]},
		})
	}
	return res, nil
}

// buildVhost constructs the complete desired ols.Vhost from store metadata,
// preserving SSL/TLSRedirect, WAF/Gzip feature flags, and Node.js ProxyApps.
func (s *Service) buildVhost(ctx context.Context, st *store.Site, version string) (ols.Vhost, error) {
	domains, err := s.store.ListDomainsBySite(ctx, st.ID)
	if err != nil {
		return ols.Vhost{}, err
	}
	aliases := []string{}
	sslOn := false
	mainDomain := st.Name
	for _, d := range domains {
		if d.Kind == "alias" {
			aliases = append(aliases, d.Domain)
		}
		if d.Kind == "main" {
			mainDomain = d.Domain
			sslOn = d.SSLenabled == 1
		}
	}

	var flags struct {
		WAFEnabled  bool `json:"waf_enabled"`
		EnableGzip  bool `json:"enable_gzip"`
		TLSRedirect *bool `json:"tls_redirect"`
	}
	if st.FeatureFlags != "" {
		_ = json.Unmarshal([]byte(st.FeatureFlags), &flags)
	}

	var proxyApps []ols.ProxyApp
	if apps, err := s.store.ListNodeApps(ctx, st.ID); err == nil {
		for _, a := range apps {
			if a.Status == "active" && a.Port > 0 {
				proxyApps = append(proxyApps, ols.ProxyApp{
					Name: a.AppName,
					Path: a.AppPath,
					Port: a.Port,
				})
			}
		}
	}

	v := ols.Vhost{
		SiteID:     st.ID,
		Domain:     st.Name,
		Aliases:    aliases,
		PHPVersion: version,
		IndexFiles: []string{"index.php", "index.html"},
		WAF:        flags.WAFEnabled,
		EnableGzip: flags.EnableGzip,
		ProxyApps:  proxyApps,
	}
	if sslOn && mainDomain != "" && s.certsRoot != "" {
		v.SSL = &ols.SSLConfig{
			CertPath: filepath.ToSlash(filepath.Join(s.certsRoot, mainDomain, "fullchain.pem")),
			KeyPath:  filepath.ToSlash(filepath.Join(s.certsRoot, mainDomain, "privkey.pem")),
		}
		v.TLSRedirect = true
		if flags.TLSRedirect != nil {
			v.TLSRedirect = *flags.TLSRedirect
		}
	}
	return v, nil
}
