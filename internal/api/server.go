// Package api, panelin REST API sunucusudur (ROADMAP W11).
// Varsayılan bağlama: 127.0.0.1 (config); public mod kurulumda bilinçli
// seçilir (ARCHITECTURE §9.4).
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/auth"
	"github.com/web-casa/llstack-panel/internal/backup"
	"github.com/web-casa/llstack-panel/internal/cloudflare"
	"github.com/web-casa/llstack-panel/internal/config"
	"github.com/web-casa/llstack-panel/internal/cron"
	"github.com/web-casa/llstack-panel/internal/crypto"
	"github.com/web-casa/llstack-panel/internal/db"
	"github.com/web-casa/llstack-panel/internal/drift"
	"github.com/web-casa/llstack-panel/internal/fm"
	"github.com/web-casa/llstack-panel/internal/git"
	"github.com/web-casa/llstack-panel/internal/health"
	"github.com/web-casa/llstack-panel/internal/jobs"
	"github.com/web-casa/llstack-panel/internal/litehttpd"
	"github.com/web-casa/llstack-panel/internal/mcp"
	"github.com/web-casa/llstack-panel/internal/nodejs"
	"github.com/web-casa/llstack-panel/internal/ols"
	"github.com/web-casa/llstack-panel/internal/optimizer"
	"github.com/web-casa/llstack-panel/internal/php"
	"github.com/web-casa/llstack-panel/internal/privclient"
	"github.com/web-casa/llstack-panel/internal/redis"
	"github.com/web-casa/llstack-panel/internal/security"
	"github.com/web-casa/llstack-panel/internal/sftp"
	"github.com/web-casa/llstack-panel/internal/site"
	"github.com/web-casa/llstack-panel/internal/ssl"
	"github.com/web-casa/llstack-panel/internal/staging"
	"github.com/web-casa/llstack-panel/internal/store"
	"github.com/web-casa/llstack-panel/internal/terminal"
	"github.com/web-casa/llstack-panel/internal/wordpress"
)

// SiteManager, site yaşam döngüsü arayüzü (site.Manager bunu sağlar).
type SiteManager interface {
	Create(ctx context.Context, req site.CreateRequest) (string, error)
	Delete(ctx context.Context, siteID string) error
	UpdateLimits(ctx context.Context, siteID string, l site.Limits) error
	SetFeatureFlags(ctx context.Context, siteID string, flags map[string]bool) error
	ListSites(ctx context.Context, userID int64) ([]store.Site, error)
	ReconcileVhost(ctx context.Context, siteID string) error
}

// Deps, sunucunun bağımlılıkları (testlerde sahte uygulamalarla doldurulur).
type Deps struct {
	Store    *store.Store
	Audit    *audit.Service
	Sessions *auth.SessionStore
	Priv      *privclient.Client // priv helper (OLS WebAdmin senkronu vb.)
	Cipher    *crypto.Cipher
	MasterKey []byte // optional raw 32-byte master key for v1 -> v2 secret re-encryption
	Cfg       *config.Config
	Log      *slog.Logger
	Web      http.Handler // gömülü SPA (webui.Handler)

	Sites     SiteManager
	SiteLocks *ols.SiteLockMap
	Files     *fm.FileService
	Uploads   *fm.UploadService
	Archive   *fm.ArchiveService
	Trash     *fm.TrashService
	PHP       *php.Service
	Git       *git.Service
	Nodejs    *nodejs.Service
	Staging   *staging.Service
	Cloudflare *cloudflare.Service
	SFTP       *sftp.Service
	DB         *db.Service
	SSL        *ssl.Service
	Backups    *backup.Service
	DriftScan  *drift.Scanner
	DriftFix   *drift.Repairer
	Cron       *cron.Service
	Security   *security.Service
	Health     *health.Checker
	Wordpress  *wordpress.Service
	LiteHTTPD   *litehttpd.Service
	Jobs        *jobs.Queue
	Redis       *redis.Service
	Optimizer   *optimizer.Service
	Checkpoints *audit.CheckpointManager
	Terminal    *terminal.Service

	Version   string
	Commit    string
	SourceURL string
}

type captchaCfgSnapshot struct {
	provider   string
	mode       string
	difficulty string
	expiresAt  time.Time
}

// Server, HTTP sunucusu.
type Server struct {
	deps                  Deps
	mux                   *http.ServeMux
	mcp                   *mcp.Server
	throttle              *loginThrottle
	challengeThrottle     *loginThrottle
	extCaptchaErrThrottle *loginThrottle
	altcha                *altchaEngine
	trustedProxies        []netip.Prefix

	loginAuthSem    chan struct{}
	loginInflightMu sync.Mutex
	loginInflightIP map[string]int

	captchaCfgMu    sync.RWMutex
	captchaCfgCache captchaCfgSnapshot

	webhookMu        sync.Mutex
	webhookLastRun   map[string]time.Time
	webhookSeenDeliv map[string]time.Time

	migrateMu      sync.Mutex
	migrateUploads map[string]*migrateUploadSlot
	migratePlans   map[string]*migratePlanSlot

	siteLocks *ols.SiteLockMap
}

// New, Server oluşturur ve rotaları kaydeder.
func New(deps Deps) *Server {
	siteLocks := deps.SiteLocks
	if siteLocks == nil {
		if lp, ok := deps.Sites.(interface{ SiteLocks() *ols.SiteLockMap }); ok {
			siteLocks = lp.SiteLocks()
		}
	}
	if siteLocks == nil {
		siteLocks = ols.NewSiteLockMap()
	}
	s := &Server{
		deps:                  deps,
		mux:                   http.NewServeMux(),
		throttle:              newLoginThrottle(5, 15*time.Minute),
		challengeThrottle:     newLoginThrottle(60, 1*time.Minute),
		extCaptchaErrThrottle: newLoginThrottle(10, 5*time.Minute),
		altcha:                newAltchaEngine(deps.Store, deps.Cipher),
		trustedProxies:        parseTrustedProxies(deps.Cfg, deps.Log),
		loginAuthSem:          make(chan struct{}, 16),
		loginInflightIP:       make(map[string]int),
		webhookLastRun:        make(map[string]time.Time),
		webhookSeenDeliv:      make(map[string]time.Time),
		migrateUploads:        make(map[string]*migrateUploadSlot),
		migratePlans:          make(map[string]*migratePlanSlot),
		siteLocks:             siteLocks,
	}
	mcpDeps := mcp.Deps{
		Store:     deps.Store,
		Audit:     deps.Audit,
		Sites:     deps.Sites,
		SiteLocks: siteLocks,
		Priv:      deps.Priv,
		Version:   deps.Version,
	}
	if deps.LiteHTTPD != nil {
		mcpDeps.LiteHTTPD = deps.LiteHTTPD
	}
	s.mcp = mcp.New(mcpDeps)
	s.routes()
	return s
}

func parseTrustedProxies(cfg *config.Config, log *slog.Logger) []netip.Prefix {
	var raw []string
	if cfg != nil && len(cfg.Listen.TrustedProxies) > 0 {
		raw = cfg.Listen.TrustedProxies
	} else {
		raw = []string{"127.0.0.1/32", "::1/128"}
	}
	out := make([]netip.Prefix, 0, len(raw))
	for _, entry := range raw {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			if p, err := netip.ParsePrefix(entry); err == nil {
				out = append(out, p)
			} else if log != nil {
				log.Warn("ignoring invalid trusted_proxies CIDR entry", "entry", entry, "error", err)
			}
		} else if a, err := netip.ParseAddr(entry); err == nil {
			out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
		} else if log != nil {
			log.Warn("ignoring invalid trusted_proxies IP entry", "entry", entry, "error", err)
		}
	}
	return out
}

// goSafe runs a background goroutine with panic recovery and structured stack logging
// so a single background task panic can never crash the entire panel daemon.
func (s *Server) goSafe(name string, fn func()) {
	go func() {
		defer func() {
			if rec := recover(); rec != nil && s.deps.Log != nil {
				s.deps.Log.Error("background goroutine panic recovered",
					"task", name, "panic", fmt.Sprint(rec), "stack", string(debug.Stack()))
			}
		}()
		fn()
	}()
}

// Handler, middleware zinciriyle sarılmış handler döndürür.
func (s *Server) Handler() http.Handler {
	var h http.Handler = s.mux
	h = s.authMiddleware(h)      // session/PAT + CSRF + zorunlu şifre değişimi
	h = s.recoverMiddleware(h)   // panic → 500 JSON
	h = s.requestIDMiddleware(h) // request_id → audit bağlamı
	return h
}

// routes, uç noktaları kaydeder.
func (s *Server) routes() {
	m := s.mux
	m.HandleFunc("GET /healthz", s.handleHealthz)

	// M7-c Native MCP Streamable HTTP (2025-03-26) — registered BEFORE SPA catch-all
	// so disabled state ALWAYS returns explicit 404 JSON (never 200 SPA HTML).
	m.HandleFunc("GET /mcp", s.mcp.HandleEndpoint)
	m.HandleFunc("POST /mcp", s.mcp.HandleEndpoint)
	m.HandleFunc("DELETE /mcp", s.mcp.HandleEndpoint)
	m.HandleFunc("GET /mcp/tools", s.mcp.HandleToolsList)

	// Gömülü SPA: "/" catch-all (API & MCP rotaları daha spesifik — kazanır).
	if s.deps.Web != nil {
		m.Handle("GET /", s.deps.Web)
	}

	// Auth (login + captcha challenge public; diğerleri oturumlu).
	m.HandleFunc("GET /api/v1/auth/captcha/challenge", s.handleCaptchaChallenge)
	m.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	m.HandleFunc("POST /api/v1/auth/logout", s.handleLogout)
	m.HandleFunc("GET /api/v1/auth/me", s.handleMe)
	m.HandleFunc("POST /api/v1/auth/change-password", s.handleChangePassword)
	m.HandleFunc("POST /api/v1/auth/change-username", s.handleChangeUsername)
	m.HandleFunc("GET /api/v1/auth/mfa/start", s.handleMFAStart)
	m.HandleFunc("POST /api/v1/auth/mfa/enable", s.handleMFAEnable)
	m.HandleFunc("POST /api/v1/auth/mfa/disable", s.handleMFADisable)
	m.HandleFunc("POST /api/v1/auth/pat", s.handlePATCreate)
	m.HandleFunc("GET /api/v1/auth/pat", s.handlePATList)
	m.HandleFunc("DELETE /api/v1/auth/pat/{id}", s.handlePATDelete)
	m.HandleFunc("GET /api/v1/auth/sessions", s.handleAuthSessionsList)
	m.HandleFunc("DELETE /api/v1/auth/sessions/{id}", s.handleAuthSessionRevoke)

	// Durum ve Ayarlar.
	m.HandleFunc("GET /api/v1/status", s.handleStatus)
	m.HandleFunc("GET /api/v1/settings", s.handleGetSettings)
	m.HandleFunc("POST /api/v1/settings", s.handleSaveSettings)
	m.HandleFunc("GET /api/v1/settings/public", s.handlePublicSettings)

	// Siteler.
	m.HandleFunc("GET /api/v1/sites", s.handleSitesList)
	m.HandleFunc("POST /api/v1/sites", s.handleSiteCreate)
	m.HandleFunc("DELETE /api/v1/sites/{id}", s.handleSiteDelete)
	m.HandleFunc("PUT /api/v1/sites/{id}/limits", s.handleSiteLimits)
	m.HandleFunc("PUT /api/v1/sites/{id}/features", s.handleSiteFeatures)
	// M6-3 Site Governance, Domains, Redirects, Dir Privacy, IP Rules, Error Pages, Reverse Proxies & Clone
	m.HandleFunc("GET /api/v1/sites/{id}/domains", s.handleSiteDomainsList)
	m.HandleFunc("POST /api/v1/sites/{id}/domains", s.handleSiteDomainAdd)
	m.HandleFunc("DELETE /api/v1/sites/{id}/domains/{domId}", s.handleSiteDomainDelete)
	m.HandleFunc("POST /api/v1/sites/{id}/domains/{domId}/primary", s.handleSiteDomainSetPrimary)
	m.HandleFunc("GET /api/v1/sites/{id}/hosting", s.handleSiteHostingGet)
	m.HandleFunc("PUT /api/v1/sites/{id}/hosting", s.handleSiteHostingPut)
	m.HandleFunc("POST /api/v1/sites/{id}/suspend", s.handleSiteSuspend)
	m.HandleFunc("POST /api/v1/sites/{id}/resume", s.handleSiteResume)
	m.HandleFunc("POST /api/v1/sites/{id}/clone", s.handleSiteClone)
	m.HandleFunc("GET /api/v1/sites/{id}/redirects", s.handleRedirectsList)
	m.HandleFunc("POST /api/v1/sites/{id}/redirects", s.handleRedirectCreate)
	m.HandleFunc("DELETE /api/v1/sites/{id}/redirects/{ruleId}", s.handleRedirectDelete)
	m.HandleFunc("GET /api/v1/sites/{id}/dir-privacy", s.handleDirPrivacyList)
	m.HandleFunc("POST /api/v1/sites/{id}/dir-privacy", s.handleDirPrivacyCreate)
	m.HandleFunc("DELETE /api/v1/sites/{id}/dir-privacy/{authId}", s.handleDirPrivacyDelete)
	m.HandleFunc("GET /api/v1/sites/{id}/ip-rules", s.handleIPRulesList)
	m.HandleFunc("POST /api/v1/sites/{id}/ip-rules", s.handleIPRuleCreate)
	m.HandleFunc("DELETE /api/v1/sites/{id}/ip-rules/{ruleId}", s.handleIPRuleDelete)
	m.HandleFunc("GET /api/v1/sites/{id}/error-pages", s.handleErrorPagesGet)
	m.HandleFunc("PUT /api/v1/sites/{id}/error-pages", s.handleErrorPagesPut)
	m.HandleFunc("GET /api/v1/sites/{id}/proxies", s.handleProxiesList)
	m.HandleFunc("POST /api/v1/sites/{id}/proxies", s.handleProxyCreate)
	m.HandleFunc("PUT /api/v1/sites/{id}/proxies/{proxyId}", s.handleProxyUpdate)
	m.HandleFunc("DELETE /api/v1/sites/{id}/proxies/{proxyId}", s.handleProxyDelete)

	// Dosya yöneticisi.
	m.HandleFunc("GET /api/v1/sites/{id}/files", s.handleFilesList)
	m.HandleFunc("GET /api/v1/sites/{id}/files/content", s.handleFileRead)
	m.HandleFunc("PUT /api/v1/sites/{id}/files/content", s.handleFileWrite)
	m.HandleFunc("POST /api/v1/sites/{id}/files/mkdir", s.handleFileMkdir)
	m.HandleFunc("POST /api/v1/sites/{id}/files/rename", s.handleFileRename)
	m.HandleFunc("POST /api/v1/sites/{id}/files/copy", s.handleFileCopy)
	m.HandleFunc("POST /api/v1/sites/{id}/files/delete", s.handleFileDelete)
	m.HandleFunc("POST /api/v1/sites/{id}/files/symlink", s.handleFileSymlink)
	m.HandleFunc("POST /api/v1/sites/{id}/files/chmod", s.handleFileChmod)
	m.HandleFunc("GET /api/v1/sites/{id}/files/download", s.handleFileDownload)
	m.HandleFunc("GET /api/v1/sites/{id}/files/search", s.handleFileSearch)

	// Upload.
	m.HandleFunc("POST /api/v1/upload/init", s.handleUploadInit)
	m.HandleFunc("POST /api/v1/upload/chunk", s.handleUploadChunk)
	m.HandleFunc("POST /api/v1/upload/finalize", s.handleUploadFinalize)
	m.HandleFunc("POST /api/v1/upload/abort", s.handleUploadAbort)

	// Arşiv + trash.
	m.HandleFunc("POST /api/v1/sites/{id}/archive", s.handleArchive)
	m.HandleFunc("POST /api/v1/sites/{id}/trash/empty", s.handleTrashEmpty)

	// Kullanıcı yönetimi + M6-4 Service Plans, LLStack Advisor & Outbound Alerting
	m.HandleFunc("GET /api/v1/users", s.handleUsersList)
	m.HandleFunc("POST /api/v1/users", s.handleUserCreate)
	m.HandleFunc("PUT /api/v1/users/{id}", s.handleUserUpdate)
	m.HandleFunc("DELETE /api/v1/users/{id}", s.handleUserDelete)
	m.HandleFunc("GET /api/v1/plans", s.handlePlansList)
	m.HandleFunc("POST /api/v1/plans", s.handlePlanCreate)
	m.HandleFunc("PUT /api/v1/plans/{id}", s.handlePlanUpdate)
	m.HandleFunc("DELETE /api/v1/plans/{id}", s.handlePlanDelete)
	m.HandleFunc("GET /api/v1/advisor", s.handleAdvisorReport)
	m.HandleFunc("POST /api/v1/advisor/fix", s.handleAdvisorFix)
	m.HandleFunc("GET /api/v1/alerts/channels", s.handleAlertChannelsList)
	m.HandleFunc("POST /api/v1/alerts/channels", s.handleAlertChannelCreate)
	m.HandleFunc("DELETE /api/v1/alerts/channels/{id}", s.handleAlertChannelDelete)
	m.HandleFunc("POST /api/v1/alerts/channels/{id}/test", s.handleAlertChannelTest)
	m.HandleFunc("GET /api/v1/alerts/deliveries", s.handleAlertDeliveriesList)
	m.HandleFunc("GET /api/v1/alerts/mail-dns", s.handleMailDNSCheck)

	// M7: Panel Own Auto-HTTPS, v1 -> v2 Migration Web UI & MCP Hub
	m.HandleFunc("GET /api/v1/panel-domain", s.handlePanelDomainGet)
	m.HandleFunc("POST /api/v1/panel-domain/precheck", s.handlePanelDomainPrecheck)
	m.HandleFunc("PUT /api/v1/panel-domain", s.handlePanelDomainPut)
	m.HandleFunc("DELETE /api/v1/panel-domain", s.handlePanelDomainDelete)
	m.HandleFunc("POST /api/v1/migrate-v1/upload", s.handleMigrateV1Upload)
	m.HandleFunc("POST /api/v1/migrate-v1/dry-run", s.handleMigrateV1DryRun)
	m.HandleFunc("POST /api/v1/migrate-v1/apply", s.handleMigrateV1Apply)
	m.HandleFunc("GET /api/v1/mcp/status", s.handleMCPStatus)
	m.HandleFunc("PUT /api/v1/mcp/config", s.handleMCPConfigPut)
	m.HandleFunc("GET /api/v1/mcp/proposals", s.handleMCPProposalsList)
	m.HandleFunc("GET /api/v1/mcp/skill.tar.gz", s.handleMCPSkillDownload)

	// PHP.
	m.HandleFunc("GET /api/v1/php/versions", s.handlePHPVersions)
	m.HandleFunc("POST /api/v1/sites/{id}/php/switch", s.handlePHPSwitch)
	m.HandleFunc("POST /api/v1/sites/{id}/php/verify-ini", s.handlePHPVerifyIni)
	m.HandleFunc("GET /api/v1/sites/{id}/php/ini", s.handlePHPIniGet)
	m.HandleFunc("PUT /api/v1/sites/{id}/php/ini", s.handlePHPIniPut)
	m.HandleFunc("GET /api/v1/sites/{id}/php/extensions", s.handlePHPExtensions)
	m.HandleFunc("POST /api/v1/sites/{id}/php/opcache-reset", s.handlePHPOpcacheReset)

	// SFTP.
	m.HandleFunc("GET /api/v1/sites/{id}/sftp", s.handleSFTPList)
	m.HandleFunc("POST /api/v1/sites/{id}/sftp", s.handleSFTPCreate)
	m.HandleFunc("DELETE /api/v1/sites/{id}/sftp/{username}", s.handleSFTPDelete)

	// Veritabanları + M3 multi-engine & read-only SQL + Per-User Valkey/Redis.
	m.HandleFunc("GET /api/v1/databases/engines", s.handleDBEngines)
	m.HandleFunc("GET /api/v1/sites/{id}/databases", s.handleDBList)
	m.HandleFunc("GET /api/v1/sites/{id}/db-users", s.handleDBUserList)
	m.HandleFunc("POST /api/v1/sites/{id}/databases", s.handleDBCreate)
	m.HandleFunc("DELETE /api/v1/sites/{id}/databases/{name}", s.handleDBDrop)
	m.HandleFunc("POST /api/v1/sites/{id}/databases/{name}/query", s.handleDBReadOnlyQuery)
	m.HandleFunc("GET /api/v1/sites/{id}/databases/{name}/export", s.handleDBExport)
	m.HandleFunc("POST /api/v1/sites/{id}/databases/{name}/import", s.handleDBImport)
	m.HandleFunc("GET /api/v1/sites/{id}/databases/diagnostics", s.handleDBDiagnostics)
	m.HandleFunc("GET /api/v1/sites/{id}/db-remote-hosts", s.handleDBRemoteHostsList)
	m.HandleFunc("POST /api/v1/sites/{id}/db-remote-hosts", s.handleDBRemoteHostCreate)
	m.HandleFunc("DELETE /api/v1/sites/{id}/db-remote-hosts/{hostId}", s.handleDBRemoteHostDelete)
	m.HandleFunc("POST /api/v1/sites/{id}/db-users", s.handleDBUserCreate)
	m.HandleFunc("DELETE /api/v1/sites/{id}/db-users/{name}", s.handleDBUserDrop)
	m.HandleFunc("POST /api/v1/sites/{id}/db-users/{name}/password", s.handleDBUserPassword)
	m.HandleFunc("POST /api/v1/sites/{id}/db-grant", s.handleDBGrant)
	m.HandleFunc("POST /api/v1/adminer/open", s.handleAdminerOpen)
	m.HandleFunc("GET /api/v1/sites/{id}/redis", s.handleRedisGet)
	m.HandleFunc("POST /api/v1/sites/{id}/redis", s.handleRedisEnable)
	m.HandleFunc("DELETE /api/v1/sites/{id}/redis", s.handleRedisDisable)

	// SSL.
	m.HandleFunc("GET /api/v1/sites/{id}/ssl", s.handleSSLInfo)
	m.HandleFunc("GET /api/v1/sites/{id}/ssl/precheck", s.handleSSLPrecheck)
	m.HandleFunc("POST /api/v1/sites/{id}/ssl/diagnose", s.handleSSLDiagnose)
	m.HandleFunc("PUT /api/v1/sites/{id}/ssl/force-https", s.handleSSLForceHTTPS)
	m.HandleFunc("POST /api/v1/sites/{id}/ssl/letsencrypt", s.handleSSLEnableLE)
	m.HandleFunc("POST /api/v1/sites/{id}/ssl/renew", s.handleSSLRenew)
	m.HandleFunc("POST /api/v1/ssl/acme-account/rotate", s.handleSSLAccountRotate)
	m.HandleFunc("POST /api/v1/sites/{id}/ssl/custom", s.handleSSLCustom)
	m.HandleFunc("POST /api/v1/sites/{id}/ssl/disable", s.handleSSLDisable)

	// Yedekler + M4 Signed Backups & Restore Rehearsal.
	m.HandleFunc("GET /api/v1/backups/signing-key", s.handleBackupSigningKeyGet)
	m.HandleFunc("POST /api/v1/backups/signing-key/rotate", s.handleBackupSigningKeyRotate)
	m.HandleFunc("POST /api/v1/sites/{id}/backups/run", s.handleBackupRun)
	m.HandleFunc("GET /api/v1/sites/{id}/backups", s.handleBackupList)
	m.HandleFunc("POST /api/v1/sites/{id}/backups/{backupId}/rehearse", s.handleBackupRehearse)
	m.HandleFunc("POST /api/v1/sites/{id}/backups/{backupId}/restore", s.handleBackupRestore)
	m.HandleFunc("GET /api/v1/sites/{id}/backups/rehearsals", s.handleBackupRehearsalsList)
	m.HandleFunc("GET /api/v1/sites/{id}/backup-schedule", s.handleSiteBackupScheduleGet)
	m.HandleFunc("POST /api/v1/sites/{id}/backup-schedule", s.handleSiteBackupScheduleSave)

	// Drift.
	m.HandleFunc("GET /api/v1/drift", s.handleDriftList)
	m.HandleFunc("POST /api/v1/drift/scan", s.handleDriftScan)
	m.HandleFunc("POST /api/v1/drift/repair", s.handleDriftRepair)
	m.HandleFunc("PUT /api/v1/drift/auto-repair", s.handleDriftAutoRepair)

	// Güncelleme merkezi (W14 / M6-2): GPG-signed RPM status & read-only repo check.
	m.HandleFunc("GET /api/v1/upgrade/status", s.handleUpgradeStatus)
	m.HandleFunc("GET /api/v1/upgrade/check", s.handleUpgradeCheck)

	// Cron yönetimi (systemd slice-isolated timers).
	m.HandleFunc("GET /api/v1/sites/{id}/crons", s.handleCronList)
	m.HandleFunc("POST /api/v1/sites/{id}/crons", s.handleCronCreate)
	m.HandleFunc("PUT /api/v1/sites/{id}/crons/{jobid}", s.handleCronUpdate)
	m.HandleFunc("DELETE /api/v1/sites/{id}/crons/{jobid}", s.handleCronDelete)
	m.HandleFunc("POST /api/v1/sites/{id}/crons/{jobid}/run", s.handleCronRun)

	// Metrikler.
	m.HandleFunc("GET /api/v1/sites/{id}/metrics", s.handleMetrics)



	// Sağlık kontrolleri.
	m.HandleFunc("GET /api/v1/health", s.handleHealthCheck)

	// Sistem kaynakları & quota durumu.
	m.HandleFunc("GET /api/v1/system/stats", s.handleSystemStats)
	m.HandleFunc("GET /api/v1/system/quota", s.handleQuotaStatus)

	// Canlı log (SSE).
	m.HandleFunc("GET /api/v1/sites/{id}/logs/tail", s.handleLogsTail)

	// S3 & Cloudflare R2 Remote Storage.
	m.HandleFunc("GET /api/v1/settings/s3", s.handleS3SettingsGet)
	m.HandleFunc("POST /api/v1/settings/s3", s.handleS3SettingsSave)
	m.HandleFunc("POST /api/v1/backups/s3/test", s.handleS3Test)

	// WordPress 1-Click Installer + M4 WordPress Toolkit & Wordfence CVE Scanner.
	m.HandleFunc("GET /api/v1/wordpress/instances", s.handleWPInstancesList)
	m.HandleFunc("GET /api/v1/wordpress/vulnerabilities/status", s.handleWPVulnStatus)
	m.HandleFunc("POST /api/v1/wordpress/vulnerabilities/sync", s.handleWPVulnSync)
	m.HandleFunc("POST /api/v1/sites/{id}/wordpress/install", s.handleWordpressInstall)
	m.HandleFunc("GET /api/v1/sites/{id}/wordpress", s.handleWPSiteGet)
	m.HandleFunc("POST /api/v1/sites/{id}/wordpress/scan", s.handleWPSiteScan)
	m.HandleFunc("GET /api/v1/sites/{id}/wordpress/options", s.handleWPOptionsGet)
	m.HandleFunc("PATCH /api/v1/sites/{id}/wordpress/options", s.handleWPOptionsPatch)
	m.HandleFunc("GET /api/v1/sites/{id}/wordpress/users", s.handleWPUsersList)
	m.HandleFunc("POST /api/v1/sites/{id}/wordpress/users/{uid}/password", s.handleWPUserPassword)
	m.HandleFunc("GET /api/v1/sites/{id}/wordpress/plugins", s.handleWPPluginsList)
	m.HandleFunc("POST /api/v1/sites/{id}/wordpress/plugins", s.handleWPPluginInstall)
	m.HandleFunc("PATCH /api/v1/sites/{id}/wordpress/plugins/{slug}", s.handleWPPluginPatch)
	m.HandleFunc("DELETE /api/v1/sites/{id}/wordpress/plugins/{slug}", s.handleWPPluginDelete)
	m.HandleFunc("GET /api/v1/sites/{id}/wordpress/themes", s.handleWPThemesList)
	m.HandleFunc("POST /api/v1/sites/{id}/wordpress/themes", s.handleWPThemeInstall)
	m.HandleFunc("PATCH /api/v1/sites/{id}/wordpress/themes/{slug}", s.handleWPThemePatch)
	m.HandleFunc("DELETE /api/v1/sites/{id}/wordpress/themes/{slug}", s.handleWPThemeDelete)
	m.HandleFunc("GET /api/v1/sites/{id}/wordpress/auto-update", s.handleWPAutoUpdateGet)
	m.HandleFunc("PUT /api/v1/sites/{id}/wordpress/auto-update", s.handleWPAutoUpdatePut)
	m.HandleFunc("POST /api/v1/sites/{id}/wordpress/redis-cache", s.handleWPRedisCache)
	m.HandleFunc("POST /api/v1/sites/{id}/wordpress/security-scan", s.handleWPSecurityScan)
	m.HandleFunc("POST /api/v1/sites/{id}/wordpress/harden", s.handleWPHarden)

	// M4: 5-Service Configuration Optimizer & 6 Server-Tier Presets.
	m.HandleFunc("GET /api/v1/optimizer/profile", s.handleOptimizerProfile)
	m.HandleFunc("GET /api/v1/optimizer/recommend", s.handleOptimizerRecommend)
	m.HandleFunc("POST /api/v1/optimizer/apply", s.handleOptimizerApply)
	m.HandleFunc("GET /api/v1/optimizer/snapshots", s.handleOptimizerSnapshots)
	m.HandleFunc("POST /api/v1/optimizer/rollback/{snapId}", s.handleOptimizerRollback)

	// Git Deploy.
	m.HandleFunc("GET /api/v1/sites/{id}/git", s.handleGitGet)
	m.HandleFunc("GET /api/v1/sites/{id}/git/history", s.handleGitHistory)
	m.HandleFunc("POST /api/v1/sites/{id}/git", s.handleGitSetup)
	m.HandleFunc("POST /api/v1/sites/{id}/git/deploy", s.handleGitDeploy)
	m.HandleFunc("DELETE /api/v1/sites/{id}/git", s.handleGitDelete)

	// Node.js
	m.HandleFunc("GET /api/v1/sites/{id}/nodejs", s.handleNodeAppsList)
	m.HandleFunc("POST /api/v1/sites/{id}/nodejs", s.handleNodeAppCreate)
	m.HandleFunc("DELETE /api/v1/sites/{id}/nodejs/{appId}", s.handleNodeAppDelete)
	m.HandleFunc("POST /api/v1/sites/{id}/nodejs/{appId}/restart", s.handleNodeAppRestart)

	// Staging
	m.HandleFunc("GET /api/v1/sites/{id}/staging", s.handleStagingList)
	m.HandleFunc("POST /api/v1/sites/{id}/staging", s.handleStagingCreate)
	m.HandleFunc("POST /api/v1/sites/{id}/staging/push", s.handleStagingPush)
	m.HandleFunc("DELETE /api/v1/sites/{id}/staging/{envId}", s.handleStagingDelete)

	// Cloudflare — Global hesap yönetimi
	m.HandleFunc("GET /api/v1/cloudflare/account", s.handleCFAccountGet)
	m.HandleFunc("POST /api/v1/cloudflare/account", s.handleCFAccountSave)
	m.HandleFunc("POST /api/v1/cloudflare/verify", s.handleCFVerifyToken)
	m.HandleFunc("GET /api/v1/cloudflare/zones", s.handleCFListZones)

	// Cloudflare — Site bazlı zone bağlaması
	m.HandleFunc("GET /api/v1/sites/{id}/cloudflare", s.handleCloudflareGet)
	m.HandleFunc("POST /api/v1/sites/{id}/cloudflare", s.handleCloudflareSave)

	// Cloudflare — DNS kayıtları
	m.HandleFunc("GET /api/v1/sites/{id}/cloudflare/dns", s.handleCFDNSList)
	m.HandleFunc("POST /api/v1/sites/{id}/cloudflare/dns", s.handleCFDNSCreate)
	m.HandleFunc("PATCH /api/v1/sites/{id}/cloudflare/dns/{recid}", s.handleCFDNSUpdate)
	m.HandleFunc("DELETE /api/v1/sites/{id}/cloudflare/dns/{recid}", s.handleCFDNSDelete)

	// Cloudflare — Zone ayarları
	m.HandleFunc("GET /api/v1/sites/{id}/cloudflare/settings", s.handleCFSettingsGet)
	m.HandleFunc("PATCH /api/v1/sites/{id}/cloudflare/settings/{key}", s.handleCFSettingUpdate)

	// Cloudflare — Cache
	m.HandleFunc("POST /api/v1/sites/{id}/cloudflare/purge", s.handleCloudflarePurge)
	m.HandleFunc("POST /api/v1/sites/{id}/cloudflare/purge-urls", s.handleCFPurgeURLs)

	// Cloudflare — Firewall kuralları
	m.HandleFunc("GET /api/v1/sites/{id}/cloudflare/firewall", s.handleCFFirewallList)
	m.HandleFunc("POST /api/v1/sites/{id}/cloudflare/firewall", s.handleCFFirewallCreate)
	m.HandleFunc("DELETE /api/v1/sites/{id}/cloudflare/firewall/{ruleid}", s.handleCFFirewallDelete)

	// Cloudflare — Analytics
	m.HandleFunc("GET /api/v1/sites/{id}/cloudflare/analytics", s.handleCFAnalytics)


	// Security (LiteHTTPD native security profile)
	m.HandleFunc("GET /api/v1/sites/{id}/security", s.handleSecurityGet)
	m.HandleFunc("POST /api/v1/sites/{id}/security", s.handleSecuritySet)
	m.HandleFunc("POST /api/v1/sites/{id}/security/waf", s.handleSecurityWAF)

	// LiteHTTPD native .htaccess audit, policy explain, 5D BotChallenge / ALTCHA v1, and Apache confconv wizard
	m.HandleFunc("POST /api/v1/litehttpd/confconv/preview", s.handleLitehttpdConfConvPreview)
	m.HandleFunc("POST /api/v1/sites/{id}/litehttpd/audit", s.handleLitehttpdAudit)
	m.HandleFunc("POST /api/v1/sites/{id}/litehttpd/explain", s.handleLitehttpdExplain)
	m.HandleFunc("GET /api/v1/sites/{id}/litehttpd/bot-challenge", s.handleBotChallengeGet)
	m.HandleFunc("PUT /api/v1/sites/{id}/litehttpd/bot-challenge", s.handleBotChallengePut)

	// M5: High-Sensitivity Opt-In Feature Flags, LiteHTTPD Advanced Security & AI Policy Center, and Sandboxed Web Terminal
	m.HandleFunc("GET /api/v1/features/m5", s.handleM5FeaturesGet)
	m.HandleFunc("PUT /api/v1/features/m5", s.handleM5FeaturesPut)
	m.HandleFunc("GET /api/v1/sites/{id}/litehttpd/modsec-bridge", s.handleModSecBridgeGet)
	m.HandleFunc("PUT /api/v1/sites/{id}/litehttpd/modsec-bridge", s.handleModSecBridgePut)
	m.HandleFunc("GET /api/v1/litehttpd/modsec/native", s.handleModSecNativeGet)
	m.HandleFunc("GET /api/v1/litehttpd/verified-bots", s.handleVerifiedBotsGet)
	m.HandleFunc("POST /api/v1/litehttpd/verified-bots/update", s.handleVerifiedBotsUpdate)
	m.HandleFunc("GET /api/v1/sites/{id}/litehttpd/ai-policy", s.handleAIPolicyGet)
	m.HandleFunc("PUT /api/v1/sites/{id}/litehttpd/ai-policy", s.handleAIPolicyPut)
	m.HandleFunc("GET /api/v1/litehttpd/policy/status", s.handlePolicyStatusGet)
	m.HandleFunc("POST /api/v1/litehttpd/policy/keygen", s.handlePolicyKeygen)
	m.HandleFunc("POST /api/v1/litehttpd/policy/revoke", s.handlePolicyRevokeKey)
	m.HandleFunc("POST /api/v1/sites/{id}/litehttpd/policy/sign", s.handlePolicySign)
	m.HandleFunc("POST /api/v1/sites/{id}/litehttpd/policy/verify", s.handlePolicyVerify)
	m.HandleFunc("POST /api/v1/sites/{id}/litehttpd/policy/unlock", s.handlePolicyUnlock)
	m.HandleFunc("GET /api/v1/litehttpd/firewalld/status", s.handleLitehttpdFirewalldStatus)
	m.HandleFunc("GET /api/v1/litehttpd/firewalld/metrics", s.handleLitehttpdFirewalldMetrics)
	m.HandleFunc("GET /api/v1/litehttpd/firewalld/whitelist", s.handleLitehttpdFirewalldWhitelist)
	m.HandleFunc("POST /api/v1/litehttpd/firewalld/allow", s.handleLitehttpdFirewalldAllow)
	m.HandleFunc("POST /api/v1/litehttpd/firewalld/unallow", s.handleLitehttpdFirewalldUnallow)
	m.HandleFunc("POST /api/v1/litehttpd/firewalld/ban", s.handleLitehttpdFirewalldBan)
	m.HandleFunc("POST /api/v1/litehttpd/firewalld/unban", s.handleLitehttpdFirewalldUnban)
	m.HandleFunc("POST /api/v1/litehttpd/firewalld/flush", s.handleLitehttpdFirewalldFlush)

	// LiteHTTPD v3.4.1 capabilities, telemetry, OLS audit, global config, Edge Auth & ESI security
	m.HandleFunc("GET /api/v1/litehttpd/capabilities", s.handleLitehttpdCapabilities)
	m.HandleFunc("GET /api/v1/litehttpd/telemetry", s.handleLitehttpdTelemetry)
	m.HandleFunc("POST /api/v1/litehttpd/ols-audit", s.handleLitehttpdOLSAudit)
	m.HandleFunc("GET /api/v1/litehttpd/global-config", s.handleLitehttpdGlobalConfigGet)
	m.HandleFunc("PUT /api/v1/litehttpd/global-config", s.handleLitehttpdGlobalConfigPut)
	m.HandleFunc("GET /api/v1/sites/{id}/litehttpd/edge-auth", s.handleEdgeAuthGet)
	m.HandleFunc("PUT /api/v1/sites/{id}/litehttpd/edge-auth", s.handleEdgeAuthPut)
	m.HandleFunc("POST /api/v1/sites/{id}/litehttpd/edge-auth/keys", s.handleEdgeAPIKeyCreate)
	m.HandleFunc("DELETE /api/v1/sites/{id}/litehttpd/edge-auth/keys/{keyId}", s.handleEdgeAPIKeyDelete)
	m.HandleFunc("POST /api/v1/sites/{id}/litehttpd/edge-auth/jwt-secrets", s.handleEdgeJWTSecretSync)
	m.HandleFunc("DELETE /api/v1/sites/{id}/litehttpd/edge-auth/jwt-secrets/{secretId}", s.handleEdgeJWTSecretDelete)
	m.HandleFunc("GET /api/v1/sites/{id}/litehttpd/esi-security", s.handleESISecurityGet)
	m.HandleFunc("PUT /api/v1/sites/{id}/litehttpd/esi-security", s.handleESISecurityPut)
	m.HandleFunc("GET /api/v1/terminal/sessions", s.handleTerminalSessionsList)
	m.HandleFunc("POST /api/v1/sites/{id}/terminal/ticket", s.handleTerminalTicketIssue)
	m.HandleFunc("GET /api/v1/sites/{id}/terminal/ws", s.handleTerminalWS)

	// Tamper-evident audit chain, external signed checkpoints & durable jobs ledger (global admin only)
	m.HandleFunc("GET /api/v1/audit/verify", s.handleAuditVerify)
	m.HandleFunc("GET /api/v1/audit/logs", s.handleAuditLogs)
	m.HandleFunc("GET /api/v1/audit/checkpoints", s.handleAuditCheckpointsList)
	m.HandleFunc("POST /api/v1/audit/checkpoint", s.handleAuditCheckpointCreate)
	m.HandleFunc("GET /api/v1/jobs", s.handleJobsList)
	m.HandleFunc("GET /api/v1/jobs/{jobId}", s.handleJobGet)

	// Webhook (NO AUTH REQUIRED — authenticated via X-Hub-Signature-256 HMAC or X-Gitlab-Token)
	m.HandleFunc("POST /api/v1/sites/{id}/webhooks/git", s.handleGitWebhookSite)
	m.HandleFunc("POST /api/v1/webhooks/git/{secret}", s.handleGitWebhook)
	// Server management
	m.HandleFunc("GET /api/v1/server/metrics", s.handleServerMetrics)
	m.HandleFunc("GET /api/v1/server/services", s.handleServerServices)
	m.HandleFunc("POST /api/v1/server/action", s.handleServerAction)
	m.HandleFunc("GET /api/v1/server/firewall", s.handleFirewallList)
	m.HandleFunc("POST /api/v1/server/firewall", s.handleFirewallRuleAdd)
	m.HandleFunc("DELETE /api/v1/server/firewall", s.handleFirewallRuleDelete)
	m.HandleFunc("PUT /api/v1/server/ssh-port", s.handleSSHPortChange)
	m.HandleFunc("PUT /api/v1/server/panel-port", s.handlePanelPortChange)

	// CDN / Cache management
	m.HandleFunc("POST /api/v1/sites/{id}/cdn/purge", s.handleCDNPurge)
	m.HandleFunc("POST /api/v1/sites/{id}/cdn/cf-purge", s.handleCDNCFPurge)
	m.HandleFunc("GET /api/v1/sites/{id}/cdn/rules", s.handleCDNRulesList)
	m.HandleFunc("POST /api/v1/sites/{id}/cdn/rules", s.handleCDNRuleCreate)
	m.HandleFunc("PUT /api/v1/sites/{id}/cdn/rules/{ruleid}", s.handleCDNRuleUpdate)
	m.HandleFunc("DELETE /api/v1/sites/{id}/cdn/rules/{ruleid}", s.handleCDNRuleDelete)
	m.HandleFunc("GET /api/v1/sites/{id}/cdn/stats", s.handleCDNStats)
}

// --- JSON yardımcıları ---

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// decodeBody, istek gövdesini sıkı kurallarla çözer (1 MiB sınır).
func decodeBody(w http.ResponseWriter, r *http.Request, v any) bool {
	return decodeBodyLimit(w, r, v, 1<<20)
}

// decodeBodyLimit decodes a JSON request body with an explicit byte limit and disallows unknown fields.
func decodeBodyLimit(w http.ResponseWriter, r *http.Request, v any, maxBytes int64) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeErr(w, http.StatusRequestEntityTooLarge, "request body too large")
			return false
		}
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid request body: %v", err))
		return false
	}
	return true
}
