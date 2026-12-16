//go:build !linux

package priv

import "net"

func cleanupOrphanTerminalUnits() {}

func handleTerminalAttach(_ *runtimeCfg, pl *privLog, conn net.Conn, req Request, entry map[string]any) {
	writeResponse(conn, Response{OK: false, Error: "sandboxed terminal requires Linux", RequestID: req.RequestID})
	entry["result"] = "failed"
	entry["error"] = "linux only"
	pl.write(entry)
}
