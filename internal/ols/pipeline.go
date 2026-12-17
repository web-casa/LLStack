package ols

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// Installer, OLS config değişikliklerini uygulayan arayüz (priv helper üzerinden).
type Installer interface {
	ReadBundle(ctx context.Context, site string) ([]Artifact, error)
	InstallBundle(ctx context.Context, site string, files []Artifact) error
	RemoveBundle(ctx context.Context, site string, names []string) error
	TestConfig(ctx context.Context) error
	Reload(ctx context.Context) error
}

// Prober, uygulanan değişikliğin gerçekten çalıştığını doğrular.
type Prober interface {
	Probe(ctx context.Context, spec ProbeSpec) error
}

// ProbeSpec, tek bir HTTP sağlık kontrolü.
type ProbeSpec struct {
	Addr                string // 127.0.0.1:443
	TLS                 bool
	Host                string
	Path                string
	AllowMaintenance503 bool
	SkipUpstream502     bool
}

// bundleFileNames, bir site bundle'ında bulunabilecek dosya adları
// (priv helper'daki olsFileAllowlist ile birebir eşleşir).
var bundleFileNames = []string{"main.conf", "vhconf.conf"}

// SiteAuditor optionally validates site-level LiteHTTPD .htaccess rules
// inside an unprivileged sandbox before reload during the 6-step pipeline.
type SiteAuditor interface {
	AuditSiteStrictCheck(ctx context.Context, siteID string) error
}

// Pipeline executes the 6-step LiteHTTPD config transaction:
//
//	1. render+validate → 2. snapshot → 3. install → 4. lshttpd -t + litehttpd-audit
//	→ 5. reload → 6. loopback health check → (on any failure) automatic detached rollback.
type Pipeline struct {
	sitesRoot       string
	certsRoot       string
	acmeWebroot     string
	installer       Installer
	prober          Prober
	auditor         SiteAuditor
	advisoryAuditor SiteAuditor
	advisoryWarn    func(siteID string, err error)

	mu sync.Mutex // serializes mutations in-process
}

// NewPipeline creates a 6-step OLS/LiteHTTPD transaction pipeline.
func NewPipeline(sitesRoot, certsRoot string, installer Installer, prober Prober) *Pipeline {
	return &Pipeline{sitesRoot: sitesRoot, certsRoot: certsRoot, acmeWebroot: DefaultACMEWebroot, installer: installer, prober: prober}
}

// SetACMEWebroot configures the default ACME HTTP-01 webroot injected into rendered vhosts.
func (p *Pipeline) SetACMEWebroot(dir string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if dir != "" {
		p.acmeWebroot = dir
	}
}

// SetAuditor attaches an optional blocking litehttpd-audit validator.
func (p *Pipeline) SetAuditor(a SiteAuditor) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.auditor = a
}

// SetAdvisoryAuditor attaches a non-blocking litehttpd-audit checker so third-party
// application .htaccess rules (e.g., LiteSpeed Cache plugin CacheKeyModify) emit
// structured warnings without blocking unrelated vhost mutations (domains, SSL, PHP, redirects).
func (p *Pipeline) SetAdvisoryAuditor(a SiteAuditor, warn func(siteID string, err error)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.advisoryAuditor = a
	p.advisoryWarn = warn
}

// Apply, bir vhost desired state'ini güvenle uygular.
// Herhangi bir aşama başarısız olursa önceki duruma dönülür ve
// dönüş (TestConfig + Reload) doğrulanır.
func (p *Pipeline) Apply(ctx context.Context, v Vhost) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if v.ACMEWebroot == "" && p.acmeWebroot != "" {
		v.ACMEWebroot = p.acmeWebroot
	}
	artifacts, err := RenderVhost(p.sitesRoot, p.certsRoot, v)
	if err != nil {
		return fmt.Errorf("render/validate: %w", err)
	}

	// Take pre-mutation snapshot for guaranteed rollback.
	snapshot, err := p.installer.ReadBundle(ctx, v.SiteID)
	if err != nil {
		return fmt.Errorf("snapshot alınamadı (değişiklik yapılmadı): %w", err)
	}

	if err := p.installer.InstallBundle(ctx, v.SiteID, artifacts); err != nil {
		return composeErr("install", err, p.rollback(ctx, v.SiteID, snapshot))
	}
	if err := p.installer.TestConfig(ctx); err != nil {
		return composeErr("ols config doğrulaması", err, p.rollback(ctx, v.SiteID, snapshot))
	}
	if p.auditor != nil {
		if err := p.auditor.AuditSiteStrictCheck(ctx, v.SiteID); err != nil {
			return composeErr("litehttpd-audit", err, p.rollback(ctx, v.SiteID, snapshot))
		}
	} else if p.advisoryAuditor != nil {
		if err := p.advisoryAuditor.AuditSiteStrictCheck(ctx, v.SiteID); err != nil && p.advisoryWarn != nil {
			p.advisoryWarn(v.SiteID, err)
		}
	}
	if err := p.installer.Reload(ctx); err != nil {
		return composeErr("reload", err, p.rollback(ctx, v.SiteID, snapshot))
	}
	if p.prober != nil {
		if err := p.prober.Probe(ctx, p.probeFor(v)); err != nil {
			return composeErr("health check", err, p.rollback(ctx, v.SiteID, snapshot))
		}
	}
	return nil
}

// probeFor, vhost için loopback sağlık probunu üretir.
func (p *Pipeline) probeFor(v Vhost) ProbeSpec {
	spec := ProbeSpec{
		Addr:                "127.0.0.1:80",
		TLS:                 false,
		Host:                v.Domain,
		Path:                "/",
		AllowMaintenance503: v.MaintenanceMode || v.Suspended,
		SkipUpstream502:     len(v.GenericProxies) > 0 || len(v.ProxyApps) > 0,
	}
	if v.SSL != nil {
		spec.Addr = "127.0.0.1:443"
		spec.TLS = true
	}
	return spec
}

// composeErr, asıl hatayı rollback sonucuyla birlikte raporlar.
// Rollback doğrulaması da başarısızsa bu KRİTİK bir durumdur ve
// hata mesajında açıkça belirtilir.
func composeErr(stage string, err, rbErr error) error {
	if rbErr != nil {
		return fmt.Errorf("%s failed: %w (ROLLBACK ALSO FAILED: %v)", stage, err, rbErr)
	}
	return fmt.Errorf("%s failed: %w (rollback applied and verified)", stage, err)
}

// Remove, bir sitenin vhost'unu güvenle kaldırır: snapshot → dosyaları
// kaldır → config testi → reload; herhangi bir aşama başarısız olursa
// snapshot geri yüklenir (site hizmette kalır).
func (p *Pipeline) Remove(ctx context.Context, site string) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	snapshot, err := p.installer.ReadBundle(ctx, site)
	if err != nil {
		return fmt.Errorf("snapshot alınamadı (değişiklik yapılmadı): %w", err)
	}

	names := append([]string{}, bundleFileNames...)
	if err := p.installer.RemoveBundle(ctx, site, names); err != nil {
		return composeErr("vhost kaldırma", err, p.rollback(ctx, site, snapshot))
	}
	if err := p.installer.TestConfig(ctx); err != nil {
		return composeErr("ols config doğrulaması", err, p.rollback(ctx, site, snapshot))
	}
	if err := p.installer.Reload(ctx); err != nil {
		return composeErr("reload", err, p.rollback(ctx, site, snapshot))
	}
	return nil
}

// rollback restores the pre-change snapshot using a detached bounded context so
// an already-cancelled or timed-out request context never skips OLS recovery.
func (p *Pipeline) rollback(_ context.Context, site string, snapshot []Artifact) error {
	rbCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	snapNames := map[string]bool{}
	for _, a := range snapshot {
		snapNames[a.RelPath] = true
	}

	if len(snapshot) > 0 {
		if err := p.installer.InstallBundle(rbCtx, site, snapshot); err != nil {
			return fmt.Errorf("snapshot geri yazılamadı: %w", err)
		}
	}
	var toRemove []string
	for _, n := range bundleFileNames {
		if !snapNames[n] {
			toRemove = append(toRemove, n)
		}
	}
	if len(toRemove) > 0 {
		if err := p.installer.RemoveBundle(rbCtx, site, toRemove); err != nil {
			return fmt.Errorf("yeni dosyalar kaldırılamadı: %w", err)
		}
	}
	if err := p.installer.TestConfig(rbCtx); err != nil {
		return fmt.Errorf("rollback sonrası config testi: %w", err)
	}
	if err := p.installer.Reload(rbCtx); err != nil {
		return fmt.Errorf("rollback sonrası reload: %w", err)
	}
	return nil
}
