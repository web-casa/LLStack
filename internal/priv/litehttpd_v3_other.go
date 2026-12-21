//go:build !linux

package priv

import (
	"context"
	"encoding/json"
	"errors"
	"os"
)

var errV3LinuxOnly = errors.New("litehttpd v3 operations require Linux")

func acquireGlobalConfLock(context.Context, string) (*os.File, error) {
	return nil, errV3LinuxOnly
}
func releaseFileLock(*os.File) {}

func runLitehttpdCapabilities(context.Context, *runtimeCfg, json.RawMessage) (map[string]any, error) {
	return nil, errV3LinuxOnly
}
func runLitehttpdTelemetry(context.Context, *runtimeCfg, json.RawMessage) (map[string]any, error) {
	return nil, errV3LinuxOnly
}
func runLitehttpdOLSAudit(context.Context, *runtimeCfg, json.RawMessage) (map[string]any, error) {
	return nil, errV3LinuxOnly
}
func runLitehttpdEdgeJWTSecretSync(context.Context, *runtimeCfg, json.RawMessage) (map[string]any, error) {
	return nil, errV3LinuxOnly
}
func runLitehttpdEdgeJWTSecretDelete(context.Context, *runtimeCfg, json.RawMessage) (map[string]any, error) {
	return nil, errV3LinuxOnly
}
func runLitehttpdGlobalConfigGet(context.Context, *runtimeCfg, json.RawMessage) (map[string]any, error) {
	return nil, errV3LinuxOnly
}
func runLitehttpdGlobalConfigPut(context.Context, *runtimeCfg, json.RawMessage) (map[string]any, error) {
	return nil, errV3LinuxOnly
}
