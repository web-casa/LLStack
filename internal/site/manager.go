// Package site, site yaşam döngüsünü yönetir (ROADMAP W4).
//
// Oluşturma: user + dizinler + cgroup + quota + vhost zinciri — her
// adımda telafi (compensation): yarıda kalan site ASLA yarım durumda
// bırakılmaz. Silme: ters sırada, yeniden denenebilir (idempotent).
package site

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/auth"
	"github.com/web-casa/llstack-panel/internal/failpoint"
	"github.com/web-casa/llstack-panel/internal/ols"
	"github.com/web-casa/llstack-panel/internal/store"
)

// Limits, site kaynak sınırları (ARCHITECTURE §7).
type Limits struct {
	CPUMax     string `json:"cpu_max"`
	MemoryMax  uint64 `json:"memory_max"`
	MemoryHigh uint64 `json:"memory_high"`
	PIDsMax    uint64 `json:"pids_max"`
	DiskMB     uint64 `json:"disk_mb"`
	Inodes     uint64 `json:"inodes"`
}

// DefaultLimits, yeni sitelerin varsayılan limitleri (5 GB disk,
// 1 çekirdek, 1 GiB RAM). Panelden site başına değiştirilebilir.
func DefaultLimits() Limits {
	return Limits{
		CPUMax:     "100000",
		MemoryMax:  1 << 30,
		MemoryHigh: 512 << 20,
		PIDsMax:    512,
		DiskMB:     5120,
		Inodes:     200000,
	}
}

// withDefaults, eksik alanları varsayılanlarla doldurur (yalnızca Create'te).
func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.CPUMax == "" {
		l.CPUMax = d.CPUMax
	}
	if l.MemoryMax == 0 {
		l.MemoryMax = d.MemoryMax
	}
	if l.MemoryHigh == 0 {
		l.MemoryHigh = d.MemoryHigh
	}
	if l.PIDsMax == 0 {
		l.PIDsMax = d.PIDsMax
	}
	if l.DiskMB == 0 {
		l.DiskMB = d.DiskMB
	}
	if l.Inodes == 0 {
		l.Inodes = d.Inodes
	}
	return l
}

// validateComplete, UpdateLimits için tam belirtim ister: kısmi
// güncellemede varsayılanların üzerine yazılması engellenir.
func (l Limits) validateComplete() error {
	if l.CPUMax == "" || l.MemoryMax == 0 || l.MemoryHigh == 0 || l.PIDsMax == 0 || l.DiskMB == 0 || l.Inodes == 0 {
		return fmt.Errorf("limitler tam belirtilmeli (cpu_max, memory_max, memory_high, pids_max, disk_mb, inodes)")
	}
	return nil
}

// CreateRequest, yeni site isteği.
type CreateRequest struct {
	Domain       string
	Aliases      []string
	AppType      string
	PHPVersion   string
	NodeVersion  string
	NodePort     int
	UserID       int64
	Limits       Limits
}

// Manager, site yaşam döngüsünü düzenler. Tüm dış sistemler arayüzler
// üzerinden gelir — birim testleri sahte uygulamalarla çalışır.
type Manager struct {
	store       *store.Store
	priv        privOps
	vhost       vhostApplier
	audit       *audit.Service
	sitesRoot   string
	certsRoot   string
	acmeWebroot string
	siteLocks   *ols.SiteLockMap
}

// privOps, site yaşam döngüsünün ihtiyaç duyduğu priv helper işlemleri.
type privOps interface {
	UserCreate(ctx context.Context, name, home string) error
	UserDelete(ctx context.Context, name string) error
	UserExists(ctx context.Context, name string) (bool, error)
	SitePrepare(ctx context.Context, siteID, user string) error
	SiteTeardown(ctx context.Context, siteID, user string) error
	CgroupLimits(ctx context.Context, siteID string, l Limits) error
	CgroupCleanup(ctx context.Context, siteID string) error
	LsphpApply(ctx context.Context, siteID, phpVersion string) error
	LsphpRemove(ctx context.Context, siteID string) error
	QuotaSet(ctx context.Context, user string, diskMB, inodes uint64) error
}

// vhostApplier, OLS vhost uygulama/kaldırma (ols.Pipeline bunu sağlar).
type vhostApplier interface {
	Apply(ctx context.Context, v ols.Vhost) error
	Remove(ctx context.Context, siteID string) error
}

// NewManager, Manager oluşturur.
func NewManager(st *store.Store, p privOps, v vhostApplier, au *audit.Service, sitesRoot string) *Manager {
	return &Manager{
		store:       st,
		priv:        p,
		vhost:       v,
		audit:       au,
		sitesRoot:   sitesRoot,
		acmeWebroot: ols.DefaultACMEWebroot,
	}
}

// SetVhostConfig configures certsRoot and acmeWebroot for ReconcileVhost.
func (m *Manager) SetVhostConfig(certsRoot, acmeWebroot string) {
	m.certsRoot = certsRoot
	if acmeWebroot != "" {
		m.acmeWebroot = acmeWebroot
	}
}

// SetSiteLocks injects the shared per-site mutex map preventing concurrent vhost lost updates.
func (m *Manager) SetSiteLocks(locks *ols.SiteLockMap) {
	m.siteLocks = locks
}

// SiteLocks returns the injected shared per-site mutex map (or nil if unset).
func (m *Manager) SiteLocks() *ols.SiteLockMap {
	return m.siteLocks
}

// ReconcileVhost rebuilds and applies the site's complete LiteHTTPD vhost from SQLite desired state,
// preserving domains, SSL/TLSRedirect, WAF/Gzip flags, ACMEWebroot, and active Node.js ProxyApps.
func (m *Manager) ReconcileVhost(ctx context.Context, siteID string) error {
	unlock := m.siteLocks.Lock(siteID)
	defer unlock()
	return m.ReconcileVhostUnlocked(ctx, siteID)
}

// ReconcileVhostUnlocked rebuilds and applies the site's complete LiteHTTPD vhost assuming
// the caller already holds m.SiteLocks().Lock(siteID).
func (m *Manager) ReconcileVhostUnlocked(ctx context.Context, siteID string) error {
	st, err := m.store.GetSite(ctx, siteID)
	if err != nil {
		return err
	}
	if st == nil {
		return fmt.Errorf("site not found: %s", siteID)
	}
	v, err := ols.BuildDesiredVhostFromStore(ctx, m.store, st, ols.DesiredVhostOptions{
		SitesRoot:        m.sitesRoot,
		CertsRoot:        m.certsRoot,
		ACMEWebroot:      m.acmeWebroot,
		RequireCertFiles: true,
	})
	if err != nil {
		return err
	}
	return m.vhost.Apply(ctx, v)
}

// ListSites, tüm site kayıtlarını döndürür. (userID == 0 ise tümü, aksi halde o kullanıcının)
func (m *Manager) ListSites(ctx context.Context, userID int64) ([]store.Site, error) {
	return m.store.ListSitesByUserID(ctx, userID)
}

// EnforcePlanForSiteCreate validates a non-admin user's Service Plan site quota and caps
// resource limits (Memory, Disk, PIDs, CPUQuotaPct) before site creation or cloning.
func EnforcePlanForSiteCreate(ctx context.Context, st *store.Store, u *store.User, req *CreateRequest) error {
	if u == nil || !u.PlanID.Valid {
		return nil
	}
	plan, err := st.GetServicePlan(ctx, u.PlanID.Int64)
	if err != nil {
		return err
	}
	if plan == nil {
		return fmt.Errorf("assigned service plan #%d not found; contact administrator", u.PlanID.Int64)
	}
	curSites, err := st.CountSitesByUser(ctx, u.ID)
	if err != nil {
		return err
	}
	if curSites >= plan.MaxSites {
		return fmt.Errorf("service plan %q limit reached (%d/%d sites)", plan.Name, curSites, plan.MaxSites)
	}
	if req.AppType == "nodejs" && !plan.AllowNodeJS {
		return fmt.Errorf("service plan %q does not allow Node.js applications", plan.Name)
	}
	planMemBytes := plan.MemoryMB * 1024 * 1024
	if req.Limits.MemoryMax == 0 || req.Limits.MemoryMax > planMemBytes {
		req.Limits.MemoryMax = planMemBytes
	}
	if req.Limits.MemoryHigh == 0 || req.Limits.MemoryHigh > planMemBytes {
		req.Limits.MemoryHigh = (planMemBytes * 3) / 4
	}
	if req.Limits.DiskMB == 0 || req.Limits.DiskMB > plan.DiskMB {
		req.Limits.DiskMB = plan.DiskMB
	}
	if req.Limits.PIDsMax == 0 || req.Limits.PIDsMax > plan.PIDsMax {
		req.Limits.PIDsMax = plan.PIDsMax
	}
	// Cap CPUMax (microseconds per 100ms period) to plan.CPUQuotaPct * 1000.
	if plan.CPUQuotaPct > 0 {
		planCPUUs := int64(plan.CPUQuotaPct) * 1000
		rawCPU := strings.TrimSpace(req.Limits.CPUMax)
		if rawCPU == "" || strings.EqualFold(rawCPU, "max") {
			req.Limits.CPUMax = strconv.FormatInt(planCPUUs, 10)
		} else if parsed, pErr := strconv.ParseInt(rawCPU, 10, 64); pErr != nil || parsed <= 0 || parsed > planCPUUs {
			req.Limits.CPUMax = strconv.FormatInt(planCPUUs, 10)
		}
	}
	return nil
}

// Create, izole bir siteyi uçtan uca kurar. Başarısızlıkta tamamlanan
// adımlar ters sırada telafi edilir ve site "failed" durumunda kalır.
func (m *Manager) Create(ctx context.Context, req CreateRequest) (string, error) {
	if err := ols.ValidateDomain(req.Domain); err != nil {
		return "", err
	}
	if panelDom, ok, _ := m.store.GetSetting(ctx, "panel.domain"); ok && strings.TrimSpace(panelDom) != "" {
		if strings.EqualFold(strings.TrimSpace(panelDom), strings.TrimSpace(req.Domain)) {
			return "", fmt.Errorf("domain %q is reserved by the panel console", req.Domain)
		}
		for _, a := range req.Aliases {
			if strings.EqualFold(strings.TrimSpace(panelDom), strings.TrimSpace(a)) {
				return "", fmt.Errorf("alias domain %q is reserved by the panel console", a)
			}
		}
	}
	for _, a := range req.Aliases {
		if err := ols.ValidateDomain(a); err != nil {
			return "", err
		}
	}
	appType := req.AppType
	if appType == "" {
		appType = "php"
	}
	if appType == "nodejs" {
		if req.PHPVersion == "" {
			req.PHPVersion = ols.DefaultFallbackPHPVersion
		}
		if req.NodePort < 29000 || req.NodePort > 29999 {
			return "", fmt.Errorf("node_port must be within dedicated range 29000..29999 (got %d)", req.NodePort)
		}
		if existing, err := m.store.GetNodeAppByPort(ctx, req.NodePort); err != nil {
			return "", err
		} else if existing != nil {
			return "", fmt.Errorf("node_port %d is already assigned to another app", req.NodePort)
		}
	}
	if !ols.SupportedPHP[req.PHPVersion] {
		return "", fmt.Errorf("desteklenmeyen PHP sürümü: %q", req.PHPVersion)
	}
	limits := req.Limits.withDefaults()

	siteID, err := m.store.GenerateSiteID(ctx, req.Domain)
	if err != nil {
		return "", err
	}
	user := "www-" + siteID
	home := path.Join(m.sitesRoot, siteID, "home")

	limitsJSON, err := json.Marshal(limits)
	if err != nil {
		return "", err
	}

	st := store.Site{
		ID: siteID, Name: req.Domain, LinuxUser: user, HomeDir: home,
		Status: "creating", AppType: appType, FeatureFlags: `{}`, Limits: string(limitsJSON),
	}
	if req.UserID > 0 {
		st.UserID = sql.NullInt64{Valid: true, Int64: req.UserID}
	}

	// DB kaydı önce: süreç izlenebilir olsun (durum makinesi).
	if err := m.store.InsertSite(ctx, st); err != nil {
		return "", fmt.Errorf("site kaydı: %w", err)
	}

	// Domain kayıtları
	if _, err := m.store.InsertDomain(ctx, store.Domain{
		SiteID: siteID, Domain: req.Domain, Kind: "main",
	}); err != nil {
		return "", fmt.Errorf("ana domain kaydı: %w", err)
	}
	for _, alias := range req.Aliases {
		if _, err := m.store.InsertDomain(ctx, store.Domain{
			SiteID: siteID, Domain: alias, Kind: "alias",
		}); err != nil {
			return "", fmt.Errorf("alias domain kaydı: %w", err)
		}
	}

	auditSite := func(result string, extra map[string]any) {
		m.audit.Write(ctx, audit.Event{
			Action: "site.create", Target: siteID, Result: result,
			Extra: extra,
		})
	}

	if appType == "php" {
		// PHP sürüm + pool kaydı (W6): desired state'in parçası.
		phpID, err := m.store.GetPHPVersionID(ctx, req.PHPVersion)
		if err != nil {
			m.store.SetSiteStatus(ctx, siteID, "failed")
			auditSite("failed", map[string]any{"step": "php.bind", "error": err.Error()})
			return "", fmt.Errorf("php sürüm bağlama: %w", err)
		}
		if err := m.store.SetSitePHPVersion(ctx, siteID, phpID); err != nil {
			m.store.SetSiteStatus(ctx, siteID, "failed")
			auditSite("failed", map[string]any{"step": "php.bind", "error": err.Error()})
			return "", fmt.Errorf("php sürüm bağlama: %w", err)
		}
		if err := m.store.UpsertPHPool(ctx, siteID, phpID, `{}`); err != nil {
			m.store.SetSiteStatus(ctx, siteID, "failed")
			auditSite("failed", map[string]any{"step": "php.pool", "error": err.Error()})
			return "", fmt.Errorf("php pool kaydı: %w", err)
		}
	}

	var proxyApps []ols.ProxyApp
	if appType == "nodejs" {
		app := &store.NodeApp{
			ID:            auth.NewRequestID(),
			SiteID:        siteID,
			AppName:       "app",
			AppPath:       "/",
			StartupScript: "npm start",
			Port:          req.NodePort,
			NodeVersion:   req.NodeVersion,
			EnvVars:       "{}",
			Status:        "active",
		}
		if err := m.store.InsertNodeApp(ctx, app); err != nil {
			m.store.SetSiteStatus(ctx, siteID, "failed")
			auditSite("failed", map[string]any{"step": "nodejs.app", "error": err.Error()})
			return "", fmt.Errorf("node app kaydı: %w", err)
		}
		proxyApps = append(proxyApps, ols.ProxyApp{
			Name: app.AppName,
			Path: app.AppPath,
			Port: app.Port,
		})
	}

	auditSite("", map[string]any{"domain": req.Domain})

	steps := []struct {
		name string
		fp   string
		fn   func() error
	}{
		{"user.create", "site.create.user_create", func() error { return m.priv.UserCreate(ctx, user, home) }},
		{"site.prepare", "site.create.site_prepare", func() error { return m.priv.SitePrepare(ctx, siteID, user) }},
		{"cgroup.limits", "site.create.cgroup_limits", func() error { return m.priv.CgroupLimits(ctx, siteID, limits) }},
		{"quota.set", "site.create.quota_set", func() error {
			if err := m.priv.QuotaSet(ctx, user, limits.DiskMB, limits.Inodes); err != nil {
				m.audit.Write(ctx, audit.Event{
					Action: "site.create.warn", Target: siteID, Result: "warn",
					Extra: map[string]any{"step": "quota.set", "error": err.Error()},
				})
			}
			return nil
		}},
		{"lsphp.apply", "site.create.lsphp_apply", func() error {
			if appType != "php" {
				return nil
			}
			return m.priv.LsphpApply(ctx, siteID, req.PHPVersion)
		}},
		{"vhost.apply", "site.create.vhost_apply", func() error {
			return m.vhost.Apply(ctx, ols.Vhost{
				SiteID:      siteID,
				Domain:      req.Domain,
				Aliases:     req.Aliases,
				PHPVersion:  req.PHPVersion,
				IndexFiles:  []string{"index.php", "index.html"},
				ProxyApps:   proxyApps,
				ACMEWebroot: m.acmeWebroot,
			})
		}},
	}

	for i, step := range steps {
		err := failpoint.Hit(step.fp)
		if err == nil {
			err = step.fn()
		}
		if err != nil {
			m.compensateCreate(siteID, user, i)
			failCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			_ = m.store.SetSiteStatus(failCtx, siteID, "failed")
			_ = m.store.ReleaseFailedSiteReservations(failCtx, siteID)
			m.audit.Write(failCtx, audit.Event{
				Action: "site.create", Target: siteID, Result: "failed",
				Extra: map[string]any{"step": step.name, "error": err.Error()},
			})
			cancel()
			return "", fmt.Errorf("site oluşturma %s adımı: %w", step.name, err)
		}
	}

	activateErr := failpoint.Hit("site.create.db_activate")
	if activateErr == nil {
		activateErr = m.store.SetSiteStatus(ctx, siteID, "active")
	}
	if activateErr != nil {
		// Runtime sağlıklı ama izlenemiyor → tutarlılık için telafi et.
		m.compensateCreate(siteID, user, len(steps))
		failCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		_ = m.store.SetSiteStatus(failCtx, siteID, "failed")
		_ = m.store.ReleaseFailedSiteReservations(failCtx, siteID)
		m.audit.Write(failCtx, audit.Event{
			Action: "site.create", Target: siteID, Result: "failed",
			Extra: map[string]any{"step": "db.status", "error": activateErr.Error()},
		})
		cancel()
		return "", fmt.Errorf("site durumu kaydedilemedi: %w", activateErr)
	}
	auditSite("success", nil)
	return siteID, nil
}

// compensateCreate rolls back completed steps in reverse order using a detached
// bounded context so request cancellation or timeout never skips cleanup.
func (m *Manager) compensateCreate(siteID, user string, done int) {
	compCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Steps: 0 user.create, 1 site.prepare, 2 cgroup.limits,
	// 3 quota.set, 4 lsphp.apply, 5 vhost.apply.
	type comp struct {
		name string
		fn   func() error
	}
	var comps []comp
	if done >= 5 {
		comps = append(comps, comp{"vhost.remove", func() error { return m.vhost.Remove(compCtx, siteID) }})
	}
	if done >= 4 {
		comps = append(comps, comp{"lsphp.remove", func() error { return m.priv.LsphpRemove(compCtx, siteID) }})
	}
	if done >= 2 {
		comps = append(comps, comp{"cgroup.cleanup", func() error { return m.priv.CgroupCleanup(compCtx, siteID) }})
	}
	if done > 0 {
		comps = append(comps, comp{"site.teardown", func() error { return m.priv.SiteTeardown(compCtx, siteID, user) }})
		comps = append(comps, comp{"user.delete", func() error { return m.priv.UserDelete(compCtx, user) }})
	}
	for _, c := range comps {
		if err := c.fn(); err != nil {
			m.audit.Write(compCtx, audit.Event{
				Action: "site.create", Target: siteID, Result: "failed",
				Extra: map[string]any{"compensation": c.name, "error": err.Error()},
			})
		}
	}
}

// Delete, siteyi ters sırada kaldırır. Bir adım başarısız olursa site
// "deleting" durumunda kalır ve Delete yeniden çağrılabilir (adımlar
// idempotenttir: eksik kaynaklar hata üretmez).
func (m *Manager) Delete(ctx context.Context, siteID string) error {
	st, err := m.store.GetSite(ctx, siteID)
	if err != nil {
		return err
	}
	if st == nil {
		return fmt.Errorf("site yok: %s", siteID)
	}
	user := st.LinuxUser

	if err := m.store.SetSiteStatus(ctx, siteID, "deleting"); err != nil {
		return err
	}
	auditDel := func(result string, extra map[string]any) {
		m.audit.Write(ctx, audit.Event{Action: "site.delete", Target: siteID, Result: result, Extra: extra})
	}
	auditDel("", nil)

	steps := []struct {
		name string
		fn   func() error
	}{
		{"vhost.remove", func() error { return m.vhost.Remove(ctx, siteID) }},
		{"lsphp.remove", func() error { return m.priv.LsphpRemove(ctx, siteID) }},
		{"cgroup.cleanup", func() error { return m.priv.CgroupCleanup(ctx, siteID) }},
		{"user.delete", func() error {
			exists, err := m.priv.UserExists(ctx, user)
			if err != nil {
				return err
			}
			if !exists {
				return nil // yeniden denemede zaten silinmiş
			}
			return m.priv.UserDelete(ctx, user)
		}},
		{"site.teardown", func() error { return m.priv.SiteTeardown(ctx, siteID, user) }},
	}
	for _, step := range steps {
		if err := step.fn(); err != nil {
			auditDel("failed", map[string]any{"step": step.name, "error": err.Error()})
			return fmt.Errorf("site silme %s adımı: %w", step.name, err)
		}
	}

	if err := m.store.DeleteSite(ctx, siteID); err != nil {
		return err
	}
	auditDel("success", nil)
	return nil
}

// UpdateLimits, site kaynak limitlerini günceller (tam belirtim zorunlu).
func (m *Manager) UpdateLimits(ctx context.Context, siteID string, l Limits) error {
	if err := l.validateComplete(); err != nil {
		return err
	}
	st, err := m.store.GetSite(ctx, siteID)
	if err != nil {
		return err
	}
	if st == nil {
		return fmt.Errorf("site yok: %s", siteID)
	}
	if err := m.priv.CgroupLimits(ctx, siteID, l); err != nil {
		return fmt.Errorf("cgroup: %w", err)
	}
	if err := m.priv.QuotaSet(ctx, st.LinuxUser, l.DiskMB, l.Inodes); err != nil {
		return fmt.Errorf("quota: %w", err)
	}
	limitsJSON, err := json.Marshal(l)
	if err != nil {
		return err
	}
	if err := m.store.UpdateSiteLimits(ctx, siteID, string(limitsJSON)); err != nil {
		return err
	}
	m.audit.Write(ctx, audit.Event{Action: "site.limits.update", Target: siteID, Result: "success"})
	return nil
}

// AllowedFeatures, site özellik anahtarları (ARCHITECTURE §10.1).
var AllowedFeatures = map[string]bool{
	"php": true, "database": true, "cron": true, "sftp": true,
	"node": true, "git": true, "ssh": true,
}

// SetFeatureFlags merges runtime feature flags into existing site feature_flags
// without clobbering non-runtime flags such as waf_enabled, tls_redirect,
// enable_gzip, enable_zstd, or ModSecurity response body limit settings.
func (m *Manager) SetFeatureFlags(ctx context.Context, siteID string, flags map[string]bool) error {
	for k := range flags {
		if !AllowedFeatures[k] {
			return fmt.Errorf("bilinmeyen özellik: %q", k)
		}
	}
	unlock := m.siteLocks.Lock(siteID)
	defer unlock()

	st, err := m.store.GetSite(ctx, siteID)
	if err != nil {
		return err
	}
	if st == nil {
		return fmt.Errorf("site yok: %s", siteID)
	}
	merged := map[string]any{}
	if strings.TrimSpace(st.FeatureFlags) != "" {
		if err := json.Unmarshal([]byte(st.FeatureFlags), &merged); err != nil {
			return fmt.Errorf("decode existing feature_flags: %w", err)
		}
		if merged == nil {
			merged = map[string]any{}
		}
	}
	for k, v := range flags {
		merged[k] = v
	}
	b, err := json.Marshal(merged)
	if err != nil {
		return err
	}
	if err := m.store.UpdateSiteFeatureFlags(ctx, siteID, string(b)); err != nil {
		return err
	}
	m.audit.Write(ctx, audit.Event{Action: "site.features.update", Target: siteID, Result: "success"})
	return nil
}
