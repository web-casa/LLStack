// Package cron manages per-site scheduled jobs backed by system-managed systemd
// timers and oneshot services bound to each site's UID and cgroup slice
// (`llstack-site-<site>.slice`), without requiring loginctl linger.
package cron

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/web-casa/llstack-panel/internal/priv"
	"github.com/web-casa/llstack-panel/internal/privclient"
	"github.com/web-casa/llstack-panel/internal/store"
)

const maxCronJobsPerSite = 64

// Service coordinates per-site systemd timers/services via llstack-priv.
type Service struct {
	st   *store.Store
	priv *privclient.Client
}

// NewService creates a cron Service.
func NewService(st *store.Store, priv *privclient.Client) *Service {
	return &Service{st: st, priv: priv}
}

// List returns all cron jobs configured for a site.
func (s *Service) List(ctx context.Context, siteID string) ([]store.CronJob, error) {
	return s.st.ListCronJobs(ctx, siteID)
}

// Create validates the schedule (including systemd OnCalendar compatibility), persists the cron job,
// and deploys its systemd timer/service bound to llstack-site-<site>.slice.
// If timer apply fails, the DB row is rolled back so DB and systemd never silently diverge.
func (s *Service) Create(ctx context.Context, siteID string, req CreateRequest) (int64, error) {
	if err := validateSchedule(req.Schedule); err != nil {
		return 0, err
	}
	if err := validateCommand(req.Command); err != nil {
		return 0, err
	}
	existing, err := s.st.ListCronJobs(ctx, siteID)
	if err != nil {
		return 0, err
	}
	if len(existing) >= maxCronJobsPerSite {
		return 0, fmt.Errorf("cron job limit reached (%d per site)", maxCronJobsPerSite)
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	id, err := s.st.InsertCronJob(ctx, store.CronJob{
		SiteID:   siteID,
		Schedule: req.Schedule,
		Command:  req.Command,
		Label:    req.Label,
		Enabled:  enabled,
	})
	if err != nil {
		return 0, err
	}
	if err := s.applyTimer(ctx, siteID, id, req.Schedule, req.Command, enabled); err != nil {
		_ = s.st.DeleteCronJob(ctx, siteID, id)
		return 0, fmt.Errorf("systemd timer apply failed: %w", err)
	}
	return id, nil
}

// Update modifies a cron job and re-applies its systemd timer/service unit.
// If apply fails, the previous DB row is restored so DB and systemd remain consistent.
func (s *Service) Update(ctx context.Context, siteID string, id int64, req CreateRequest) error {
	if err := validateSchedule(req.Schedule); err != nil {
		return err
	}
	if err := validateCommand(req.Command); err != nil {
		return err
	}
	jobs, err := s.st.ListCronJobs(ctx, siteID)
	if err != nil {
		return err
	}
	var prev *store.CronJob
	for i := range jobs {
		if jobs[i].ID == id {
			prev = &jobs[i]
			break
		}
	}
	if prev == nil {
		return store.ErrNotFound
	}
	enabled := prev.Enabled
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	if err := s.st.UpdateCronJob(ctx, siteID, id, req.Schedule, req.Command, req.Label, enabled); err != nil {
		return err
	}
	if err := s.applyTimer(ctx, siteID, id, req.Schedule, req.Command, enabled); err != nil {
		_ = s.st.UpdateCronJob(ctx, siteID, id, prev.Schedule, prev.Command, prev.Label, prev.Enabled)
		return fmt.Errorf("systemd timer update failed: %w", err)
	}
	return nil
}

// Delete removes the systemd timer/service units FIRST, and only deletes the SQLite row
// after unit removal succeeds so a failed teardown never leaves orphaned privileged timers.
func (s *Service) Delete(ctx context.Context, siteID string, id int64) error {
	jobs, err := s.st.ListCronJobs(ctx, siteID)
	if err != nil {
		return err
	}
	found := false
	for _, j := range jobs {
		if j.ID == id {
			found = true
			break
		}
	}
	if !found {
		return store.ErrNotFound
	}
	if s.priv != nil {
		if _, err := s.priv.Call(ctx, "cron.timer_remove", map[string]any{
			"site":   siteID,
			"job_id": id,
		}); err != nil {
			return fmt.Errorf("remove systemd timer: %w", err)
		}
	}
	return s.st.DeleteCronJob(ctx, siteID, id)
}

// RunNow triggers an immediate one-shot run of the job inside its per-site slice.
func (s *Service) RunNow(ctx context.Context, siteID string, id int64) error {
	jobs, err := s.st.ListCronJobs(ctx, siteID)
	if err != nil {
		return err
	}
	found := false
	for _, j := range jobs {
		if j.ID == id {
			found = true
			break
		}
	}
	if !found {
		return store.ErrNotFound
	}
	if s.priv == nil {
		return errors.New("privileged helper unavailable")
	}
	_, err = s.priv.Call(ctx, "cron.timer_run", map[string]any{
		"site":   siteID,
		"job_id": id,
	})
	return err
}

func (s *Service) applyTimer(ctx context.Context, siteID string, id int64, schedule, command string, enabled bool) error {
	if s.priv == nil {
		return nil
	}
	_, err := s.priv.Call(ctx, "cron.timer_apply", map[string]any{
		"site":     siteID,
		"job_id":   id,
		"schedule": schedule,
		"command":  command,
		"enabled":  enabled,
	})
	return err
}

// CreateRequest describes a site cron job creation/update payload.
// Enabled is a pointer so omitted JSON fields default to true on create and preserve state on update.
type CreateRequest struct {
	Schedule string `json:"schedule"`
	Command  string `json:"command"`
	Label    string `json:"label"`
	Enabled  *bool  `json:"enabled"`
}

func validateSchedule(s string) error {
	if _, err := priv.CronToSystemdCalendar(s); err != nil {
		return fmt.Errorf("invalid cron expression: %w", err)
	}
	return nil
}

func validateCommand(cmd string) error {
	if strings.TrimSpace(cmd) == "" {
		return fmt.Errorf("command cannot be empty")
	}
	if strings.ContainsAny(cmd, "\r\n\x00%") {
		return fmt.Errorf("command cannot contain control or specifier characters")
	}
	forbidden := []string{";", "&&", "||", "|", "`", "$", ">", "<", "&", "$("}
	for _, f := range forbidden {
		if strings.Contains(cmd, f) {
			return fmt.Errorf("unsafe shell token in cron command: %q", f)
		}
	}
	return nil
}
