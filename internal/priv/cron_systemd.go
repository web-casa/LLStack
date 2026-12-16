package priv

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
)

var (
	reCronField = regexp.MustCompile(`^[0-9*,/-]{1,32}$`)
	dowNames    = map[int]string{
		0: "Sun", 1: "Mon", 2: "Tue", 3: "Wed", 4: "Thu", 5: "Fri", 6: "Sat", 7: "Sun",
	}
)

// CronToSystemdCalendar deterministically translates a 5-field POSIX cron expression
// (minute hour dom month dow) into a systemd OnCalendar= specification.
func CronToSystemdCalendar(expr string) (string, error) {
	fields := strings.Fields(strings.TrimSpace(expr))
	if len(fields) != 5 {
		return "", fmt.Errorf("cron expression must have 5 fields (got %d)", len(fields))
	}
	for _, f := range fields {
		if !reCronField.MatchString(f) {
			return "", fmt.Errorf("invalid cron field %q", f)
		}
	}
	// POSIX cron treats simultaneous day-of-month and day-of-week as OR, whereas systemd
	// OnCalendar= treats them as AND. Reject the ambiguous combination upfront so schedules
	// never silently change semantics.
	if fields[2] != "*" && fields[4] != "*" {
		return "", errors.New("combining day-of-month and day-of-week is not supported (POSIX OR vs systemd AND); create two separate cron jobs instead")
	}

	minPart, err := convertCronNumericField(fields[0], 0, 59, true)
	if err != nil {
		return "", fmt.Errorf("minute field: %w", err)
	}
	hourPart, err := convertCronNumericField(fields[1], 0, 23, true)
	if err != nil {
		return "", fmt.Errorf("hour field: %w", err)
	}
	domPart, err := convertCronNumericField(fields[2], 1, 31, true)
	if err != nil {
		return "", fmt.Errorf("day-of-month field: %w", err)
	}
	monPart, err := convertCronNumericField(fields[3], 1, 12, true)
	if err != nil {
		return "", fmt.Errorf("month field: %w", err)
	}
	dowPart, err := convertCronDOWField(fields[4])
	if err != nil {
		return "", fmt.Errorf("day-of-week field: %w", err)
	}

	dateTime := fmt.Sprintf("*-%s-%s %s:%s:00", monPart, domPart, hourPart, minPart)
	if dowPart != "" {
		return dowPart + " " + dateTime, nil
	}
	return dateTime, nil
}

func convertCronNumericField(field string, minVal, maxVal int, pad2 bool) (string, error) {
	if field == "*" {
		return "*", nil
	}
	if strings.HasPrefix(field, "*/") {
		step, err := strconv.Atoi(field[2:])
		if err != nil || step <= 0 || step > maxVal-minVal+1 {
			return "", fmt.Errorf("invalid step %q", field)
		}
		if pad2 {
			return fmt.Sprintf("%02d/%d", minVal, step), nil
		}
		return fmt.Sprintf("%d/%d", minVal, step), nil
	}
	parts := strings.Split(field, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			return "", fmt.Errorf("empty token in %q", field)
		}
		base := p
		stepStr := ""
		if idx := strings.IndexByte(p, '/'); idx >= 0 {
			base = p[:idx]
			stepStr = p[idx+1:]
			step, err := strconv.Atoi(stepStr)
			if err != nil || step <= 0 || step > maxVal-minVal+1 {
				return "", fmt.Errorf("invalid step in %q", p)
			}
			stepStr = "/" + strconv.Itoa(step)
		}
		if strings.Contains(base, "-") {
			bounds := strings.Split(base, "-")
			if len(bounds) != 2 {
				return "", fmt.Errorf("invalid range %q", base)
			}
			a, err1 := strconv.Atoi(bounds[0])
			b, err2 := strconv.Atoi(bounds[1])
			if err1 != nil || err2 != nil || a < minVal || b > maxVal || a > b {
				return "", fmt.Errorf("range out of bounds %q", base)
			}
			if pad2 {
				out = append(out, fmt.Sprintf("%02d..%02d%s", a, b, stepStr))
			} else {
				out = append(out, fmt.Sprintf("%d..%d%s", a, b, stepStr))
			}
			continue
		}
		if base == "*" {
			if len(parts) > 1 {
				return "", fmt.Errorf("wildcard '*' cannot appear inside comma list %q", field)
			}
			if stepStr != "" {
				if pad2 {
					out = append(out, fmt.Sprintf("%02d%s", minVal, stepStr))
				} else {
					out = append(out, fmt.Sprintf("%d%s", minVal, stepStr))
				}
			} else {
				out = append(out, "*")
			}
			continue
		}
		v, err := strconv.Atoi(base)
		if err != nil || v < minVal || v > maxVal {
			return "", fmt.Errorf("value out of bounds %q", base)
		}
		if pad2 {
			out = append(out, fmt.Sprintf("%02d%s", v, stepStr))
		} else {
			out = append(out, fmt.Sprintf("%d%s", v, stepStr))
		}
	}
	return strings.Join(out, ","), nil
}

func convertCronDOWField(field string) (string, error) {
	if field == "*" {
		return "", nil
	}
	if strings.Contains(field, "/") {
		return "", fmt.Errorf("step syntax unsupported in day-of-week %q", field)
	}
	parts := strings.Split(field, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if strings.Contains(p, "-") {
			bounds := strings.Split(p, "-")
			if len(bounds) != 2 {
				return "", fmt.Errorf("invalid dow range %q", p)
			}
			a, err1 := strconv.Atoi(bounds[0])
			b, err2 := strconv.Atoi(bounds[1])
			if err1 != nil || err2 != nil || a < 0 || a > 7 || b < 0 || b > 7 {
				return "", fmt.Errorf("dow out of bounds %q", p)
			}
			out = append(out, dowNames[a]+".."+dowNames[b])
			continue
		}
		v, err := strconv.Atoi(p)
		if err != nil || v < 0 || v > 7 {
			return "", fmt.Errorf("dow out of bounds %q", p)
		}
		out = append(out, dowNames[v])
	}
	return strings.Join(out, ","), nil
}

func validateCronCommand(cmd string) error {
	cmd = strings.TrimSpace(cmd)
	if cmd == "" || len(cmd) > 1024 {
		return errors.New("command must be 1..1024 bytes")
	}
	if strings.ContainsAny(cmd, "\r\n\x00%") {
		return errors.New("command contains forbidden control or specifier characters")
	}
	for _, bad := range []string{";", "&&", "||", "|", "`", "$", ">", "<", "&"} {
		if strings.Contains(cmd, bad) {
			return fmt.Errorf("unsafe shell token %q in cron command", bad)
		}
	}
	return nil
}

func cronUnitBase(siteID string, jobID int64) string {
	return fmt.Sprintf("llstack-cron-%s-%d", siteID, jobID)
}

// opCronTimerApply creates/updates a system-managed systemd service + timer pair
// strictly bound to the tenant's UID and per-site slice (llstack-site-<site>.slice).
func opCronTimerApply(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		Site     string `json:"site"`
		JobID    int64  `json:"job_id"`
		Schedule string `json:"schedule"`
		Command  string `json:"command"`
		Enabled  bool   `json:"enabled"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("cron.timer_apply: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return nil, nil, errors.New("cron.timer_apply: invalid site id")
	}
	if a.JobID <= 0 || a.JobID > 999999999 {
		return nil, nil, errors.New("cron.timer_apply: invalid job_id")
	}
	if err := cfg.registry.VerifySiteBinding(a.Site, "www-"+a.Site, ""); err != nil {
		return nil, nil, fmt.Errorf("cron.timer_apply: %w", err)
	}
	onCalendar, err := CronToSystemdCalendar(a.Schedule)
	if err != nil {
		return nil, nil, fmt.Errorf("cron.timer_apply: %w", err)
	}
	if err := validateCronCommand(a.Command); err != nil {
		return nil, nil, fmt.Errorf("cron.timer_apply: %w", err)
	}

	siteUser := "www-" + a.Site
	siteBase := path.Join(cfg.sitesRoot, a.Site)
	homeDir := path.Join(siteBase, "home")
	tmpDir := path.Join(siteBase, "tmp")
	logsDir := path.Join(siteBase, "logs")
	sliceName := siteSliceName(a.Site)
	unitBase := cronUnitBase(a.Site, a.JobID)
	svcName := unitBase + ".service"
	timerName := unitBase + ".timer"
	sysDir := cfg.getSystemdDir()

	var svc strings.Builder
	fmt.Fprintf(&svc, "[Unit]\nDescription=LLStack Site Cron Job #%d (Site: %s)\nAfter=network.target %s\n\n", a.JobID, a.Site, sliceName)
	svc.WriteString("[Service]\n")
	svc.WriteString("Type=oneshot\n")
	fmt.Fprintf(&svc, "User=%s\n", siteUser)
	fmt.Fprintf(&svc, "Group=%s\n", siteUser)
	fmt.Fprintf(&svc, "Slice=%s\n", sliceName)
	fmt.Fprintf(&svc, "WorkingDirectory=%s\n", homeDir)
	fmt.Fprintf(&svc, "Environment=\"HOME=%s\" \"TMPDIR=%s\" \"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin\"\n", homeDir, tmpDir)
	fmt.Fprintf(&svc, "ExecStart=/usr/bin/bash -c %s\n", strconv.Quote(strings.TrimSpace(a.Command)))
	svc.WriteString("TimeoutStartSec=3600s\n")
	svc.WriteString("NoNewPrivileges=yes\n")
	svc.WriteString("PrivateTmp=yes\n")
	svc.WriteString("ProtectSystem=strict\n")
	svc.WriteString("RestrictSUIDSGID=yes\n")
	fmt.Fprintf(&svc, "ReadWritePaths=%s %s %s\n", homeDir, tmpDir, logsDir)

	var timer strings.Builder
	fmt.Fprintf(&timer, "[Unit]\nDescription=LLStack Site Cron Timer #%d (Site: %s)\n\n", a.JobID, a.Site)
	timer.WriteString("[Timer]\n")
	fmt.Fprintf(&timer, "OnCalendar=%s\n", onCalendar)
	timer.WriteString("Persistent=false\n")
	fmt.Fprintf(&timer, "Unit=%s\n\n", svcName)
	timer.WriteString("[Install]\nWantedBy=timers.target\n")

	systemctl, _ := bin("systemctl")
	p := &plan{}
	// Remove any legacy user-writable crontab to prevent double execution during upgrades.
	p.remove("/var/spool/cron/" + siteUser)
	p.write(fileWrite{path: path.Join(sysDir, svcName), content: svc.String(), mode: 0o644})
	p.write(fileWrite{path: path.Join(sysDir, timerName), content: timer.String(), mode: 0o644})
	p.exec(systemctl, "daemon-reload")
	if a.Enabled {
		p.exec(systemctl, "enable", "--now", timerName)
	} else {
		p.execBestEffort(systemctl, "disable", "--now", "--no-block", timerName)
	}
	return p, map[string]any{
		"site":        a.Site,
		"job_id":      a.JobID,
		"service":     svcName,
		"timer":       timerName,
		"slice":       sliceName,
		"on_calendar": onCalendar,
		"enabled":     a.Enabled,
	}, nil
}

// opCronTimerRemove disables, stops, and deletes a site cron timer/service pair.
func opCronTimerRemove(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		Site  string `json:"site"`
		JobID int64  `json:"job_id"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("cron.timer_remove: %w", err)
	}
	if !reSiteID.MatchString(a.Site) || a.JobID <= 0 || a.JobID > 999999999 {
		return nil, nil, errors.New("cron.timer_remove: invalid site or job_id")
	}
	if err := cfg.registry.VerifySiteBinding(a.Site, "www-"+a.Site, ""); err != nil {
		return nil, nil, fmt.Errorf("cron.timer_remove: %w", err)
	}
	unitBase := cronUnitBase(a.Site, a.JobID)
	svcName := unitBase + ".service"
	timerName := unitBase + ".timer"
	sysDir := cfg.getSystemdDir()

	systemctl, _ := bin("systemctl")
	p := &plan{}
	// Use best-effort + --no-block so removing a running oneshot cron never blocks planMu
	// or aborts before removing the unit files.
	p.execBestEffort(systemctl, "disable", "--now", "--no-block", timerName)
	p.execBestEffort(systemctl, "stop", "--no-block", svcName)
	p.remove(path.Join(sysDir, timerName))
	p.remove(path.Join(sysDir, svcName))
	p.exec(systemctl, "daemon-reload")
	return p, map[string]any{"site": a.Site, "job_id": a.JobID, "removed": true}, nil
}

// opCronTimerRun manually triggers a site cron oneshot service immediately inside its site slice.
func opCronTimerRun(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		Site  string `json:"site"`
		JobID int64  `json:"job_id"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("cron.timer_run: %w", err)
	}
	if !reSiteID.MatchString(a.Site) || a.JobID <= 0 || a.JobID > 999999999 {
		return nil, nil, errors.New("cron.timer_run: invalid site or job_id")
	}
	if err := cfg.registry.VerifySiteBinding(a.Site, "www-"+a.Site, ""); err != nil {
		return nil, nil, fmt.Errorf("cron.timer_run: %w", err)
	}
	svcName := cronUnitBase(a.Site, a.JobID) + ".service"
	systemctl, _ := bin("systemctl")
	p := &plan{}
	p.exec(systemctl, "start", "--no-block", svcName)
	return p, map[string]any{"site": a.Site, "job_id": a.JobID, "service": svcName, "triggered": true}, nil
}
