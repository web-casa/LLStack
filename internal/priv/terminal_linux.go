//go:build linux

package priv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/creack/pty"
)

const (
	systemdRunBin        = "/usr/bin/systemd-run"
	terminalIdleTimeout  = 10 * time.Minute
	terminalMaxDuration  = 60 * time.Minute
)

var termSem = make(chan struct{}, maxTerminalConns)

// handleTerminalAttach runs an isolated per-site bash PTY inside systemd-run
// bound to llstack-site-<site>.slice, non-root www-<site>, cleared capabilities,
// NoNewPrivileges=yes, PrivateTmp=yes, ProtectSystem=strict, and optional PrivateNetwork=yes.
// Streams frames over the existing SO_PEERCRED-authenticated Unix socket without ever logging keystrokes.
func handleTerminalAttach(cfg *runtimeCfg, pl *privLog, conn net.Conn, req Request, entry map[string]any) {
	select {
	case termSem <- struct{}{}:
		defer func() { <-termSem }()
	default:
		writeResponse(conn, Response{OK: false, Error: "maximum concurrent terminal sessions reached", RequestID: req.RequestID})
		entry["result"] = "rejected"
		entry["error"] = "max concurrent terminal sessions"
		pl.write(entry)
		return
	}

	a, err := validateTerminalAttach(cfg, req.Args)
	if err != nil {
		writeResponse(conn, Response{OK: false, Error: err.Error(), RequestID: req.RequestID})
		entry["result"] = "rejected"
		entry["error"] = err.Error()
		pl.write(entry)
		return
	}
	entry["site"] = a.Site
	entry["session_id"] = a.SessionID

	uid, gid, err := lookupSiteUIDGID(a.Site)
	if err != nil {
		writeResponse(conn, Response{OK: false, Error: err.Error(), RequestID: req.RequestID})
		entry["result"] = "failed"
		entry["error"] = err.Error()
		pl.write(entry)
		return
	}

	siteHome := filepath.Join(cfg.sitesRoot, a.Site, "home")
	siteTmp := filepath.Join(cfg.sitesRoot, a.Site, "tmp")
	if fi, err := os.Stat(siteHome); err != nil || !fi.IsDir() {
		writeResponse(conn, Response{OK: false, Error: "site home directory missing", RequestID: req.RequestID})
		entry["result"] = "failed"
		entry["error"] = "site home missing"
		pl.write(entry)
		return
	}
	_ = os.MkdirAll(siteTmp, 0o750)
	_ = os.Chown(siteTmp, int(uid), int(gid))

	unitName := fmt.Sprintf("llstack-term-%s.service", a.SessionID)
	sliceName := siteSliceName(a.Site)
	privNet := "yes"
	if a.PrivateNetwork != nil && !*a.PrivateNetwork {
		privNet = "no"
	}

	sessCtx, sessCancel := context.WithTimeout(context.Background(), terminalMaxDuration)
	defer sessCancel()

	// Use `systemd-run --pty` attached via a local PTY pair so systemd allocates
	// and manages the target service's PTY natively (zero init_t SELinux AVCs on
	// llstack_term_devpts_t and automatic SIGWINCH propagation on pty.Setsize).
	argv := []string{
		"--wait",
		"--collect",
		"--quiet",
		"--pty",
		"--unit=" + unitName,
		"--description=LLStack Sandboxed Web Terminal for " + a.Site,
		"--property=Slice=" + sliceName,
		"--property=User=www-" + a.Site,
		"--property=Group=www-" + a.Site,
		"--property=WorkingDirectory=" + siteHome,
		"--property=RuntimeMaxSec=3600",
		"--property=KillMode=control-group",
		"--property=SendSIGKILL=yes",
		"--property=NoNewPrivileges=yes",
		"--property=PrivateTmp=yes",
		"--property=PrivateDevices=yes",
		"--property=ProtectSystem=strict",
		"--property=ProtectHome=yes",
		"--property=ReadWritePaths=" + siteHome + " " + siteTmp,
		"--property=ProtectKernelTunables=yes",
		"--property=ProtectKernelModules=yes",
		"--property=ProtectControlGroups=yes",
		"--property=ProtectClock=yes",
		"--property=LockPersonality=yes",
		"--property=RestrictRealtime=yes",
		"--property=RestrictSUIDSGID=yes",
		"--property=RestrictNamespaces=yes",
		"--property=CapabilityBoundingSet=",
		"--property=AmbientCapabilities=",
		"--property=PrivateNetwork=" + privNet,
		"--property=Environment=TERM=xterm-256color",
		"--property=Environment=HOME=" + siteHome,
		"--property=Environment=TMPDIR=" + siteTmp,
		"--property=Environment=PATH=/usr/local/bin:/usr/bin:/bin",
		"--property=Environment=HISTFILE=/dev/null",
		"--property=Environment=HISTSIZE=0",
		"--",
		"/bin/bash", "--noprofile", "--norc",
	}

	cmd := exec.CommandContext(sessCtx, systemdRunBin, argv...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8", "TERM=xterm-256color"}
	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{Cols: a.Cols, Rows: a.Rows})
	if err != nil {
		writeResponse(conn, Response{OK: false, Error: fmt.Sprintf("start sandboxed terminal unit: %v", err), RequestID: req.RequestID})
		entry["result"] = "failed"
		entry["error"] = err.Error()
		pl.write(entry)
		return
	}
	// Guarantee transient systemd unit teardown even on early error or panic.
	unitStopped := false
	stopUnitOnce := func() {
		if unitStopped {
			return
		}
		unitStopped = true
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = exec.CommandContext(stopCtx, "/usr/bin/systemctl", "stop", unitName).Run()
		stopCancel()
	}
	defer stopUnitOnce()

	// Wait for systemd to finish namespace/uid/capability drop and execve, then fail-closed
	// unless the live process is verified inside the target site slice as non-root with 0 caps.
	mainPID, cgroupPath, capEff, noNewPrivs, verifyErr := inspectTerminalUnit(sessCtx, unitName, uid, sliceName)
	if verifyErr != nil {
		_ = ptmx.Close()
		stopUnitOnce()
		_ = cmd.Wait()
		writeResponse(conn, Response{OK: false, Error: fmt.Sprintf("terminal sandbox verification failed: %v", verifyErr), RequestID: req.RequestID})
		entry["result"] = "failed"
		entry["error"] = verifyErr.Error()
		pl.write(entry)
		return
	}

	// Clear short request deadline; streaming session is bounded by idle + max duration timers.
	_ = conn.SetDeadline(time.Time{})

	meta := map[string]any{
		"session_id":      a.SessionID,
		"site":            a.Site,
		"unit_name":       unitName,
		"slice":           sliceName,
		"pid":             mainPID,
		"uid":             uid,
		"gid":             gid,
		"cgroup_path":     cgroupPath,
		"cap_eff":         capEff,
		"no_new_privs":    noNewPrivs,
		"private_network": privNet == "yes",
	}
	if err := writeResponseKeepOpen(conn, Response{OK: true, Data: meta, RequestID: req.RequestID}); err != nil {
		_ = ptmx.Close()
		stopUnitOnce()
		_ = cmd.Wait()
		entry["result"] = "failed"
		entry["error"] = fmt.Sprintf("write terminal handshake: %v", err)
		pl.write(entry)
		return
	}

	startedAt := time.Now()
	var bytesIn atomic.Int64
	var bytesOut atomic.Int64
	var writeMu sync.Mutex
	sendFrame := func(ft byte, payload []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		// Bound each write so a stalled reader cannot pin writeMu or hold a global terminal slot.
		_ = conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
		return WriteTermFrame(conn, ft, payload)
	}

	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())

	// Idle & max-duration watchdog.
	done := make(chan struct{})
	var closeReason atomic.Value
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-sessCtx.Done():
				closeReason.CompareAndSwap(nil, "max_duration_exceeded")
				_ = conn.Close()
				_ = ptmx.Close()
				return
			case <-ticker.C:
				idle := time.Since(time.Unix(0, lastActivity.Load()))
				if idle >= terminalIdleTimeout {
					closeReason.CompareAndSwap(nil, "idle_timeout")
					sessCancel()
					_ = conn.Close()
					_ = ptmx.Close()
					return
				}
			}
		}
	}()

	// Goroutine 1: PTY stdout -> Unix socket TermFrameStdout (never logged).
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 16*1024)
		for {
			n, rErr := ptmx.Read(buf)
			if n > 0 {
				bytesOut.Add(int64(n))
				lastActivity.Store(time.Now().UnixNano())
				if wErr := sendFrame(TermFrameStdout, buf[:n]); wErr != nil {
					closeReason.CompareAndSwap(nil, "client_write_closed")
					sessCancel()
					return
				}
			}
			if rErr != nil {
				return
			}
		}
	}()

	// Goroutine 2: Unix socket TermFrameStdin / TermFrameResize -> PTY master (never logged).
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			ft, payload, rErr := ReadTermFrame(conn)
			if rErr != nil {
				if !errors.Is(rErr, io.EOF) {
					closeReason.CompareAndSwap(nil, "client_disconnected")
				}
				sessCancel()
				_ = ptmx.Close()
				return
			}
			lastActivity.Store(time.Now().UnixNano())
			switch ft {
			case TermFrameStdin:
				if len(payload) > 0 {
					bytesIn.Add(int64(len(payload)))
					if _, wErr := ptmx.Write(payload); wErr != nil {
						return
					}
				}
			case TermFrameResize:
				var rz TermResizePayload
				if json.Unmarshal(payload, &rz) == nil && rz.Cols >= 20 && rz.Cols <= 400 && rz.Rows >= 5 && rz.Rows <= 120 {
					_ = pty.Setsize(ptmx, &pty.Winsize{Cols: rz.Cols, Rows: rz.Rows})
				}
			}
		}
	}()

	// Wait for systemd-run process to finish, then guarantee cleanup of the transient unit.
	waitErr := cmd.Wait()
	exitCode := 0
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			exitCode = ee.ExitCode()
		} else {
			exitCode = -1
		}
	}

	// Ensure no orphan child processes survive inside the transient unit.
	stopUnitOnce()

	reason, _ := closeReason.Load().(string)
	if reason == "" {
		reason = "exited"
	}
	exitBytes, _ := json.Marshal(TermExitPayload{ExitCode: exitCode, Reason: reason})
	_ = sendFrame(TermFrameExit, exitBytes)

	close(done)
	_ = ptmx.Close()
	_ = conn.Close()
	wg.Wait()

	// Append strictly redacted metadata to append-only priv.log (ZERO keystrokes/output).
	entry["result"] = "success"
	entry["unit_name"] = unitName
	entry["pid"] = mainPID
	entry["cgroup_path"] = cgroupPath
	entry["cap_eff"] = capEff
	entry["no_new_privs"] = noNewPrivs
	entry["exit_code"] = exitCode
	entry["reason"] = reason
	entry["bytes_in"] = bytesIn.Load()
	entry["bytes_out"] = bytesOut.Load()
	entry["duration_ms"] = time.Since(startedAt).Milliseconds()
	entry["redacted"] = true
	pl.write(entry)
}

// cleanupOrphanTerminalUnits stops any leftover llstack-term-*.service units from a prior helper crash.
func cleanupOrphanTerminalUnits() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/systemctl", "list-units", "--type=service", "--plain", "--no-legend", "llstack-term-*.service").Output()
	if err != nil {
		return
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && strings.HasPrefix(fields[0], "llstack-term-") && strings.HasSuffix(fields[0], ".service") {
			sCtx, sCancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = exec.CommandContext(sCtx, "/usr/bin/systemctl", "stop", fields[0]).Run()
			sCancel()
		}
	}
}

func cgroupHasExactSliceComponent(cgroupPath, expectedSlice string) bool {
	for _, part := range strings.Split(strings.Trim(cgroupPath, "/"), "/") {
		if part == expectedSlice {
			return true
		}
	}
	return false
}

func readProcStartTime(pid int) (string, bool) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return "", false
	}
	s := string(b)
	// Field 2 (comm) may contain spaces/parens; anchor at last ')'.
	idx := strings.LastIndexByte(s, ')')
	if idx < 0 || idx+2 >= len(s) {
		return "", false
	}
	fields := strings.Fields(s[idx+2:])
	// Field 22 (starttime) is index 19 after field 3 (state) at index 0.
	if len(fields) <= 19 {
		return "", false
	}
	return fields[19], true
}

func inspectTerminalUnit(ctx context.Context, unitName string, expectedUID uint32, expectedSlice string) (pid int, cgroupPath, capEff string, noNewPrivs bool, err error) {
	deadline := time.Now().Add(3 * time.Second)
	var lastUID string
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			break
		}
		// Always query authoritative MainPID and ControlGroup from systemd in a single call.
		qCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		out, qErr := exec.CommandContext(qCtx, "/usr/bin/systemctl", "show", "-p", "MainPID", "-p", "ControlGroup", unitName).Output()
		cancel()
		var unitCG string
		pid = 0
		if qErr == nil {
			for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
				if strings.HasPrefix(line, "MainPID=") {
					if n, convErr := strconv.Atoi(strings.TrimPrefix(line, "MainPID=")); convErr == nil && n > 1 {
						pid = n
					}
				} else if strings.HasPrefix(line, "ControlGroup=") {
					unitCG = strings.TrimSpace(strings.TrimPrefix(line, "ControlGroup="))
				}
			}
		}
		if pid > 1 && unitCG != "" {
			st1, ok1 := readProcStartTime(pid)
			if !ok1 {
				time.Sleep(40 * time.Millisecond)
				continue
			}
			cgroupPath = ""
			if b, rErr := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid)); rErr == nil {
				for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
					// Prefer cgroup v2 unified hierarchy line ("0::/path").
					if strings.HasPrefix(line, "0::") {
						cgroupPath = strings.TrimPrefix(line, "0::")
						break
					}
				}
			}
			var euidOK bool
			capEff = ""
			noNewPrivs = false
			if b, rErr := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid)); rErr == nil {
				for _, line := range strings.Split(string(b), "\n") {
					switch {
					case strings.HasPrefix(line, "Uid:"):
						fields := strings.Fields(strings.TrimPrefix(line, "Uid:"))
						if len(fields) >= 2 {
							lastUID = fields[1]
							if u, convErr := strconv.ParseUint(fields[1], 10, 32); convErr == nil && uint32(u) == expectedUID {
								euidOK = true
							}
						}
					case strings.HasPrefix(line, "CapEff:"):
						capEff = strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
					case strings.HasPrefix(line, "NoNewPrivs:"):
						noNewPrivs = strings.TrimSpace(strings.TrimPrefix(line, "NoNewPrivs:")) == "1"
					}
				}
			}
			// Re-verify starttime to rule out PID reuse between /proc/cgroup and /proc/status reads.
			st2, ok2 := readProcStartTime(pid)
			if ok2 && st1 == st2 && euidOK && noNewPrivs && capEff == "0000000000000000" &&
				cgroupPath == unitCG && cgroupHasExactSliceComponent(cgroupPath, expectedSlice) {
				return pid, cgroupPath, capEff, noNewPrivs, nil
			}
		}
		time.Sleep(40 * time.Millisecond)
	}
	return pid, cgroupPath, capEff, noNewPrivs, fmt.Errorf(
		"sandbox invariants not met (pid=%d uid=%s want=%d capEff=%s nnp=%v cgroup=%q wantSlice=%q)",
		pid, lastUID, expectedUID, capEff, noNewPrivs, cgroupPath, expectedSlice,
	)
}
