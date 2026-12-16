package priv

import (
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"time"
)

var (
	reHookSiteID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	reHookGroup  = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
)

// RunLsphpSockReady implements `llstack-priv lsphp-sock-ready`, invoked by
// systemd's ExecStartPost=+ inside llstack-lsphp@<site>.service.
// Production CLI enforces root euid and never exposes test bypass flags.
func RunLsphpSockReady(args []string, stdout, stderr io.Writer) int {
	if os.Geteuid() != 0 {
		fmt.Fprintf(stderr, "lsphp-sock-ready: must run as root (euid=%d)\n", os.Geteuid())
		return 1
	}
	return runLsphpSockReadyInternal(args, stdout, stderr, false)
}

// RunLsphpSockReadyTestOnly runs lsphp-sock-ready with skipChown for non-root unit tests.
func RunLsphpSockReadyTestOnly(args []string, stdout, stderr io.Writer) int {
	return runLsphpSockReadyInternal(args, stdout, stderr, true)
}

func runLsphpSockReadyInternal(args []string, stdout, stderr io.Writer, skipChown bool) int {
	fs := flag.NewFlagSet("lsphp-sock-ready", flag.ContinueOnError)
	fs.SetOutput(stderr)
	siteID := fs.String("site", "", "validated site ID")
	workerGroup := fs.String("group", "", "LiteHTTPD worker group")
	runDir := fs.String("run-dir", "/run/llstack/lsphp", "base runtime directory for lsphp sockets")
	timeout := fs.Duration("timeout", 5*time.Second, "max wait duration for socket creation")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if err := lsphpSockReady(*siteID, *workerGroup, *runDir, *timeout, skipChown); err != nil {
		fmt.Fprintf(stderr, "lsphp-sock-ready: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "ready: %s\n", filepath.Join(*runDir, *siteID, "lsphp.sock"))
	return 0
}

func lookupHookOwner(siteID, workerGroup string, skipChown bool) (int, int, error) {
	if skipChown {
		return 0, 0, nil
	}
	u, err := user.Lookup("www-" + siteID)
	if err != nil {
		return 0, 0, fmt.Errorf("lookup user www-%s: %w", siteID, err)
	}
	g, err := user.LookupGroup(workerGroup)
	if err != nil {
		return 0, 0, fmt.Errorf("lookup group %s: %w", workerGroup, err)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return 0, 0, fmt.Errorf("parse uid %q: %w", u.Uid, err)
	}
	gid, err := strconv.Atoi(g.Gid)
	if err != nil {
		return 0, 0, fmt.Errorf("parse gid %q: %w", g.Gid, err)
	}
	return uid, gid, nil
}
