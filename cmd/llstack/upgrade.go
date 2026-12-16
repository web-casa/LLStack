package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/web-casa/llstack-panel/internal/store"
	"github.com/web-casa/llstack-panel/internal/upgrade"
)

func ctlAuditVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit-verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "config file path")
	dbPathFlag := fs.String("db", "", "override SQLite database path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	dbPath, err := resolveDBPath(*cfgPath, *dbPathFlag)
	if err != nil {
		fmt.Fprintf(stderr, "audit-verify: %v\n", err)
		return 1
	}
	if err := ensureRegularNoSymlink(dbPath); err != nil {
		fmt.Fprintf(stderr, "audit-verify: %v\n", err)
		return 1
	}
	if err := rejectSymlinkSidecars(dbPath); err != nil {
		fmt.Fprintf(stderr, "audit-verify: %v\n", err)
		return 1
	}
	st, err := store.Open(dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "audit-verify: open db: %v\n", err)
		return 1
	}
	defer st.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rep, err := st.VerifyAuditChain(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "audit-verify: %v\n", err)
		return 1
	}
	writeJSON(stdout, rep)
	if !rep.Valid {
		return 1
	}
	return 0
}

func ctlUpgrade(args []string, stdout, stderr io.Writer) int {
	return upgrade.Run(args, stdout, stderr)
}
