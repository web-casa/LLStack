//go:build !linux

package priv

import (
	"context"
	"encoding/json"
	"errors"
)

func runWPScan(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	if _, err := validateWPScan(cfg, raw); err != nil {
		return nil, err
	}
	return nil, errors.New("wp.scan is only supported on Linux")
}

func runWPAction(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	if _, _, err := validateWPAction(cfg, raw); err != nil {
		return nil, err
	}
	return nil, errors.New("wp.action is only supported on Linux")
}

func runWPHarden(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	if _, err := validateWPHarden(cfg, raw); err != nil {
		return nil, err
	}
	return nil, errors.New("wp.harden is only supported on Linux")
}
