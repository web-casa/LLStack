//go:build !linux

package priv

import (
	"errors"
	"time"
)

func lsphpSockReady(siteID, workerGroup, runDir string, timeout time.Duration, skipChown bool) error {
	return errors.New("lsphp-sock-ready is only supported on Linux")
}
