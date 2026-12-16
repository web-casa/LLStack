//go:build !linux

package priv

import (
	"context"
	"encoding/json"
	"errors"
)

func runLitehttpdConfConv(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	if _, err := validateLitehttpdConfConv(raw); err != nil {
		return nil, err
	}
	return nil, errors.New("litehttpd.confconv is only supported on Linux")
}
