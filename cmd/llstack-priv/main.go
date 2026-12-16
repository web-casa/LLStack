// Standalone privileged helper binary for LLStack Panel.
// Installed separately from /usr/bin/llstack so SELinux enforces strict
// domain separation between llstack_t (unprivileged web panel) and
// llstack_priv_t (root privileged helper).
package main

import (
	"os"

	"github.com/web-casa/llstack-panel/internal/priv"
	"github.com/web-casa/llstack-panel/internal/upgrade"
)

func main() {
	if os.Getenv("LLSTACK_FILE_WORKER") == "1" || os.Getenv("AURAPANEL_FILE_WORKER") == "1" {
		os.Exit(priv.WorkerMain(os.Args[1:]))
	}
	if os.Getenv("LLSTACK_SCRIPT_WORKER") == "1" || os.Getenv("AURAPANEL_SCRIPT_WORKER") == "1" {
		os.Exit(priv.ScriptWorkerMain(os.Args[1:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "lsphp-sock-ready" {
		os.Exit(priv.RunLsphpSockReady(os.Args[2:], os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "upgrade" {
		os.Exit(upgrade.Run(os.Args[2:], os.Stdout, os.Stderr))
	}
	os.Exit(priv.Main(os.Args[1:]))
}
