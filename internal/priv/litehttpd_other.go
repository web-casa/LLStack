//go:build !linux

package priv

import (
	"context"
	"encoding/json"
	"errors"
)

func runLitehttpdAudit(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	return nil, errors.New("litehttpd.audit is only supported on Linux")
}

func runLitehttpdExplain(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	return nil, errors.New("litehttpd.explain is only supported on Linux")
}

func runLitehttpdHtaccessUpdate(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	return nil, errors.New("litehttpd.htaccess_update is only supported on Linux")
}

const auditStageRoot = "/run/llstack/audit-stage"

func cleanupStaleAuditStageDirs(string) {}
