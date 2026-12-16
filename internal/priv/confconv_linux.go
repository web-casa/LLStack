//go:build linux

package priv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

// runLitehttpdConfConv stages Apache config in an isolated temp dir, runs
// `litehttpd-confconv --input <conf> --output <outDir> [portmap=...]` strictly
// dropped to the unprivileged panel UID/GID (NEVER root), and safely reads all
// generated OLS/LiteHTTPD config files through Go 1.27 os.OpenRoot.
func runLitehttpdConfConv(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	args, err := validateLitehttpdConfConv(raw)
	if err != nil {
		return nil, err
	}
	if cfg == nil || cfg.panelUID == 0 || cfg.panelGID == 0 {
		return nil, errors.New("litehttpd.confconv: refusing execution without non-root panel UID/GID")
	}

	toolBin := resolveLitehttpdTool(litehttpdConfConvBin, "/usr/local/lsws/bin/litehttpd-confconv")
	if fi, err := os.Stat(toolBin); err != nil || fi.IsDir() {
		return nil, fmt.Errorf("litehttpd.confconv: binary not found (%s or /usr/local/lsws/bin/litehttpd-confconv)", litehttpdConfConvBin)
	}

	stageBase := auditStageRoot
	if os.Geteuid() != 0 && cfg.stageDir != "" {
		stageBase = cfg.stageDir
		if err := os.MkdirAll(stageBase, 0o711); err != nil {
			return nil, fmt.Errorf("litehttpd.confconv stage base: %w", err)
		}
	} else {
		if err := ensureRootTraverseDir(stageBase, 0o711); err != nil {
			return nil, fmt.Errorf("litehttpd.confconv stage root: %w", err)
		}
	}

	workDir, err := os.MkdirTemp(stageBase, "lht-confconv-*")
	if err != nil {
		return nil, fmt.Errorf("litehttpd.confconv workdir: %w", err)
	}
	defer os.RemoveAll(workDir)
	if err := os.Chmod(workDir, 0o711); err != nil {
		return nil, err
	}

	inFile := filepath.Join(workDir, "httpd.conf")
	if err := os.WriteFile(inFile, []byte(args.ApacheConf), 0o644); err != nil {
		return nil, fmt.Errorf("litehttpd.confconv write input: %w", err)
	}
	outDir := filepath.Join(workDir, "out")
	if err := os.Mkdir(outDir, 0o700); err != nil {
		return nil, fmt.Errorf("litehttpd.confconv outdir: %w", err)
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(outDir, int(cfg.panelUID), int(cfg.panelGID)); err != nil {
			return nil, fmt.Errorf("litehttpd.confconv chown outdir: %w", err)
		}
	}

	argv := []string{"--input", inFile, "--output", outDir}
	if args.PortMap != "" {
		argv = append(argv, "portmap="+args.PortMap)
	}

	runCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	cmd := exec.CommandContext(runCtx, toolBin, argv...)
	cmd.Dir = outDir
	cmd.Env = []string{
		"PATH=/usr/bin:/bin",
		"LANG=C.UTF-8",
		"HOME=" + outDir,
		"TMPDIR=" + outDir,
	}
	sysAttr := &syscall.SysProcAttr{
		Setpgid:   true,
		Pdeathsig: syscall.SIGTERM,
	}
	if os.Geteuid() == 0 {
		sysAttr.Credential = &syscall.Credential{Uid: cfg.panelUID, Gid: cfg.panelGID}
	}
	cmd.SysProcAttr = sysAttr
	cmd.Cancel = func() error {
		if cmd.Process != nil && cmd.Process.Pid > 0 {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = 2 * time.Second

	stdout := &cappedBuffer{limit: litehttpdOutLimit, onOverflow: cancel}
	stderr := &cappedBuffer{limit: 64 << 10}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	runErr := cmd.Run()
	if stdout.overflowed {
		return nil, fmt.Errorf("litehttpd.confconv output exceeded %d bytes", litehttpdOutLimit)
	}
	exitCode := 0
	if runErr != nil {
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			exitCode = ee.ExitCode()
		} else {
			return nil, fmt.Errorf("litehttpd.confconv exec: %w", runErr)
		}
	}

	// Safely read generated files via Go 1.27 os.OpenRoot (blocks symlink escapes).
	outRoot, err := os.OpenRoot(outDir)
	if err != nil {
		return nil, fmt.Errorf("litehttpd.confconv open output root: %w", err)
	}
	defer outRoot.Close()

	listenersConf := ""
	if b, _, err := readRootFileLimited(outRoot, "listeners.conf", confConvMaxOutput); err == nil {
		listenersConf = string(b)
	}
	vhostsConf := ""
	if b, _, err := readRootFileLimited(outRoot, "vhosts.conf", confConvMaxOutput); err == nil {
		vhostsConf = string(b)
	}

	vhosts := []map[string]any{}
	if vhDir, err := outRoot.Open("vhosts"); err == nil {
		entries, _ := vhDir.ReadDir(confConvMaxVhosts)
		_ = vhDir.Close()
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, e := range entries {
			if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			vhBytes, _, err := readRootFileLimited(outRoot, "vhosts/"+e.Name()+"/vhconf.conf", confConvMaxOutput)
			if err != nil {
				continue
			}
			vhosts = append(vhosts, map[string]any{
				"name":   e.Name(),
				"vhconf": string(vhBytes),
			})
		}
	}

	return map[string]any{
		"tool":           toolBin,
		"exit_code":      exitCode,
		"passed":         exitCode == 0,
		"stdout":         string(stdout.buf.Bytes()),
		"stderr":         string(stderr.buf.Bytes()),
		"listeners_conf": listenersConf,
		"vhosts_conf":    vhostsConf,
		"vhosts":         vhosts,
	}, nil
}
