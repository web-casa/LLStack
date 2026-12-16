//go:build !linux

package priv

import (
	"context"
	"encoding/json"
	"errors"
)

func runSiteTarExtract(_ context.Context, _ *runtimeCfg, _ json.RawMessage) (map[string]any, error) {
	return nil, errors.New("site.tar_extract is only supported on Linux")
}

func runSiteTarPack(_ context.Context, _ *runtimeCfg, _ json.RawMessage) (map[string]any, error) {
	return nil, errors.New("site.tar_pack is only supported on Linux")
}
