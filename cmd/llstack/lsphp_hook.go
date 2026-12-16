package main

import (
	"io"

	"github.com/web-casa/llstack-panel/internal/priv"
)

func runLsphpSockReady(args []string, stdout, stderr io.Writer) int {
	return priv.RunLsphpSockReady(args, stdout, stderr)
}
