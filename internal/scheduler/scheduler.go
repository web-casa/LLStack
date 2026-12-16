package scheduler

import (
	"context"
	"fmt"
	"log/slog"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/web-casa/llstack-panel/internal/backup"
	"github.com/web-casa/llstack-panel/internal/ssl"
	"github.com/web-casa/llstack-panel/internal/store"
)

const (
	sslRenewInterval    = 6 * time.Hour
	maxConcurrentBackup = 2
)

// Service runs scheduled background maintenance: global/per-site backups and SSL auto-renewal.
type Service struct {
	st         *store.Store
	backups    *backup.Service
	ssl        *ssl.Service
	log        *slog.Logger
	stop       chan struct{}
	stopOnce   sync.Once
	backupSem  chan struct{}
	sslRunning atomic.Bool
	lastSSLRun time.Time
	mu         sync.Mutex
	inFlight   map[string]bool
}

func New(st *store.Store, backups *backup.Service, log *slog.Logger) *Service {
	return &Service{
		st:        st,
		backups:   backups,
		log:       log,
		stop:      make(chan struct{}),
		backupSem: make(chan struct{}, maxConcurrentBackup),
		inFlight:  make(map[string]bool),
	}
}

// SetSSL wires the SSL service so scheduled automatic Let's Encrypt renewal runs continuously.
func (s *Service) SetSSL(sslSvc *ssl.Service) {
	s.ssl = sslSvc
}

func (s *Service) goSafe(name string, fn func()) {
	go func() {
		defer func() {
			if rec := recover(); rec != nil && s.log != nil {
				s.log.Error("scheduler goroutine panic recovered",
					"task", name, "panic", fmt.Sprint(rec), "stack", string(debug.Stack()))
			}
		}()
		fn()
	}()
}

// Start launches the scheduler loop in a panic-protected goroutine.
func (s *Service) Start() {
	s.goSafe("scheduler.loop", s.loop)
}

// Stop gracefully terminates the scheduler loop (idempotent via sync.Once).
func (s *Service) Stop() {
	s.stopOnce.Do(func() {
		close(s.stop)
	})
}

func (s *Service) loop() {
	now := time.Now()
	initial := time.Until(now.Truncate(time.Minute).Add(time.Minute))
	select {
	case <-s.stop:
		return
	case <-time.After(initial):
	}

	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	if s.log != nil {
		s.log.Info("zamanlayıcı servisi başlatıldı")
	}

	// Run an initial SSL renewal check shortly after startup so overdue certs renew promptly.
	s.maybeRunSSLRenew(time.Now())

	for {
		select {
		case <-s.stop:
			return
		case t := <-ticker.C:
			s.checkAndRunBackups(t)
			s.maybeRunSSLRenew(t)
		}
	}
}

func (s *Service) maybeRunSSLRenew(now time.Time) {
	if s.ssl == nil {
		return
	}
	if !s.lastSSLRun.IsZero() && now.Sub(s.lastSSLRun) < sslRenewInterval {
		return
	}
	if !s.sslRunning.CompareAndSwap(false, true) {
		return
	}
	s.lastSSLRun = now
	s.goSafe("ssl.renew_due", func() {
		defer s.sslRunning.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		renewed, err := s.ssl.RenewDue(ctx)
		if err != nil {
			if s.log != nil {
				s.log.Error("scheduled ssl renewal error", "error", err)
			}
			return
		}
		if renewed > 0 && s.log != nil {
			s.log.Info("scheduled ssl certificates renewed", "count", renewed)
		}
	})
}

func (s *Service) shouldRunScheduled(ctx context.Context, runKey, hhmm, freq string, now time.Time) (string, bool) {
	if hhmm == "" {
		return "", false
	}
	currentDay := strings.ToLower(now.Weekday().String())
	if !freqMatches(freq, currentDay) {
		return "", false
	}
	// Parse target HH:MM and trigger once per day as soon as current time >= scheduled HH:MM
	// (prevents missed runs on minute jitter and prevents duplicate runs within the same day).
	parts := strings.Split(hhmm, ":")
	if len(parts) != 2 {
		return "", false
	}
	todayStr := now.Format("2006-01-02")
	if lastDay, ok, _ := s.st.GetSetting(ctx, "scheduler.last_run."+runKey); ok && lastDay == todayStr {
		return "", false
	}
	if now.Format("15:04") < hhmm {
		return "", false
	}
	s.mu.Lock()
	if s.inFlight[runKey] {
		s.mu.Unlock()
		return "", false
	}
	s.inFlight[runKey] = true
	s.mu.Unlock()
	return todayStr, true
}

func (s *Service) clearInFlight(runKey string) {
	s.mu.Lock()
	delete(s.inFlight, runKey)
	s.mu.Unlock()
}

func (s *Service) markRunStarted(runKey, todayStr string) {
	dbCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = s.st.SetSetting(dbCtx, "scheduler.last_run."+runKey, todayStr)
}

// checkAndRunBackups checks global and per-site backup schedules with per-day idempotency.
func (s *Service) checkAndRunBackups(now time.Time) {
	if s.backups == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// ── 1. Sunucu/Admin Global Yedeklemesi ──────────────────────────────────
	if gEnabled, ok, _ := s.st.GetSetting(ctx, "backup_global_enabled"); ok && gEnabled == "1" {
		gTime, _, _ := s.st.GetSetting(ctx, "backup_global_time")
		gFreq, _, _ := s.st.GetSetting(ctx, "backup_global_frequency")

		if todayStr, ok := s.shouldRunScheduled(ctx, "global_backup", gTime, gFreq, now); ok {
			if s.log != nil {
				s.log.Info("global oto-yedek tetiklendi", "saat", gTime)
			}
			s.goSafe("backup.global", func() { s.runGlobalBackup("global_backup", todayStr) })
		}
	}

	// ── 2. Site Bazlı Kullanıcı Yedeklemesi ─────────────────────────────────
	sites, err := s.st.ListSites(ctx)
	if err != nil {
		if s.log != nil {
			s.log.Error("zamanlayıcı: siteler alınamadı", "error", err)
		}
		return
	}
	for _, site := range sites {
		siteID := site.ID
		enabled, ok, _ := s.st.GetSetting(ctx, fmt.Sprintf("site_backup_enabled_%s", siteID))
		if !ok || enabled != "1" {
			continue
		}
		sTime, _, _ := s.st.GetSetting(ctx, fmt.Sprintf("site_backup_time_%s", siteID))
		sFreq, _, _ := s.st.GetSetting(ctx, fmt.Sprintf("site_backup_frequency_%s", siteID))

		runKey := "site_backup_" + siteID
		if todayStr, ok := s.shouldRunScheduled(ctx, runKey, sTime, sFreq, now); ok {
			if s.log != nil {
				s.log.Info("site oto-yedek tetiklendi", "site", siteID, "saat", sTime)
			}
			s.goSafe("backup.site."+siteID, func() { s.runSiteBackup(siteID, runKey, todayStr) })
		}
	}
}

func freqMatches(freq, currentDay string) bool {
	return freq == "daily" || freq == currentDay || freq == ""
}

func (s *Service) runGlobalBackup(runKey, todayStr string) {
	defer s.clearInFlight(runKey)
	select {
	case <-s.stop:
		return
	case s.backupSem <- struct{}{}:
	}
	defer func() { <-s.backupSem }()
	// Persist the daily marker only after acquiring a worker slot so restarts while queued retry cleanly.
	s.markRunStarted(runKey, todayStr)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
	defer cancel()
	sites, err := s.st.ListSites(ctx)
	if err != nil {
		if s.log != nil {
			s.log.Error("global yedek: siteler alınamadı", "error", err)
		}
		return
	}
	kind, _, _ := s.st.GetSetting(ctx, "backup_global_kind")
	if kind == "" {
		kind = "full"
	}
	for _, site := range sites {
		if s.log != nil {
			s.log.Info("global yedek: başlatılıyor", "site", site.ID)
		}
		if _, err := s.backups.Run(ctx, site.ID, kind); err != nil && s.log != nil {
			s.log.Error("global yedek: hata", "site", site.ID, "error", err)
		}
	}
}

func (s *Service) runSiteBackup(siteID, runKey, todayStr string) {
	defer s.clearInFlight(runKey)
	select {
	case <-s.stop:
		return
	case s.backupSem <- struct{}{}:
	}
	defer func() { <-s.backupSem }()
	s.markRunStarted(runKey, todayStr)

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Hour)
	defer cancel()
	kind, _, _ := s.st.GetSetting(ctx, fmt.Sprintf("site_backup_kind_%s", siteID))
	if kind == "" {
		kind = "full"
	}
	if _, err := s.backups.Run(ctx, siteID, kind); err != nil && s.log != nil {
		s.log.Error("site oto-yedek: hata", "site", siteID, "error", err)
	}
}
