//go:build !linux

package priv

import (
	"context"
	"encoding/json"
	"errors"
)

var errM5LinuxOnly = errors.New("litehttpd M5 security operations require Linux")

func runLitehttpdVerifiedBotsCheck(context.Context, *runtimeCfg, json.RawMessage) (map[string]any, error) {
	return nil, errM5LinuxOnly
}
func runLitehttpdVerifiedBotsUpdate(context.Context, *runtimeCfg, json.RawMessage) (map[string]any, error) {
	return nil, errM5LinuxOnly
}
func runLitehttpdModSecNativeStatus(context.Context, *runtimeCfg, json.RawMessage) (map[string]any, error) {
	return nil, errM5LinuxOnly
}
func runLitehttpdPolicyStatus(context.Context, *runtimeCfg, json.RawMessage) (map[string]any, error) {
	return nil, errM5LinuxOnly
}
func runLitehttpdPolicyKeygen(context.Context, *runtimeCfg, json.RawMessage) (map[string]any, error) {
	return nil, errM5LinuxOnly
}
func runLitehttpdPolicyRevokeKey(context.Context, *runtimeCfg, json.RawMessage) (map[string]any, error) {
	return nil, errM5LinuxOnly
}
func runLitehttpdPolicySign(context.Context, *runtimeCfg, json.RawMessage) (map[string]any, error) {
	return nil, errM5LinuxOnly
}
func runLitehttpdPolicyVerify(context.Context, *runtimeCfg, json.RawMessage) (map[string]any, error) {
	return nil, errM5LinuxOnly
}
func runLitehttpdPolicyUnlock(context.Context, *runtimeCfg, json.RawMessage) (map[string]any, error) {
	return nil, errM5LinuxOnly
}
func runLitehttpdFirewalldStatus(context.Context, *runtimeCfg, json.RawMessage) (map[string]any, error) {
	return nil, errM5LinuxOnly
}
func runLitehttpdFirewalldMetrics(context.Context, *runtimeCfg, json.RawMessage) (map[string]any, error) {
	return nil, errM5LinuxOnly
}
func runLitehttpdFirewalldBan(context.Context, *runtimeCfg, json.RawMessage) (map[string]any, error) {
	return nil, errM5LinuxOnly
}
func runLitehttpdFirewalldUnban(context.Context, *runtimeCfg, json.RawMessage) (map[string]any, error) {
	return nil, errM5LinuxOnly
}
func runLitehttpdFirewalldFlush(context.Context, *runtimeCfg, json.RawMessage) (map[string]any, error) {
	return nil, errM5LinuxOnly
}
func runLitehttpdFirewalldWhitelist(context.Context, *runtimeCfg, json.RawMessage) (map[string]any, error) {
	return nil, errM5LinuxOnly
}
func runLitehttpdFirewalldAllow(context.Context, *runtimeCfg, json.RawMessage) (map[string]any, error) {
	return nil, errM5LinuxOnly
}
func runLitehttpdFirewalldUnallow(context.Context, *runtimeCfg, json.RawMessage) (map[string]any, error) {
	return nil, errM5LinuxOnly
}
