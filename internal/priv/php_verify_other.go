//go:build !linux

package priv

import (
	"context"
	"encoding/json"
	"errors"
)

func runPHPVerifyIni(_ context.Context, _ *runtimeCfg, _ json.RawMessage) (map[string]any, error) {
	return nil, errors.New("php.verify_ini is only supported on Linux")
}
