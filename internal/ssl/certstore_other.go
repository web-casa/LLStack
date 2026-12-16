//go:build !linux

package ssl

import "errors"

func swapDirAtomic(stageDir, liveDir string) error {
	return errors.New("RENAME_EXCHANGE unsupported on non-linux")
}
