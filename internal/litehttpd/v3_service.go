package litehttpd

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/web-casa/llstack-panel/internal/audit"
)

// GetCapabilities probes LiteHTTPD v3.4.1 runtime capabilities via llstack-priv.
func (s *Service) GetCapabilities(ctx context.Context) (map[string]any, error) {
	if s.priv == nil {
		return nil, errors.New("priv helper not connected")
	}
	return s.priv.Call(ctx, "litehttpd.capabilities", map[string]any{})
}

// GetTelemetry retrieves LiteHTTPD v3.4.1 runtime telemetry counters via llstack-priv.
func (s *Service) GetTelemetry(ctx context.Context) (map[string]any, error) {
	if s.priv == nil {
		return nil, errors.New("priv helper not connected")
	}
	return s.priv.Call(ctx, "litehttpd.telemetry", map[string]any{})
}

// RunOLSAudit executes LiteHTTPD OLS configuration auditing via llstack-priv and records an audit event.
func (s *Service) RunOLSAudit(ctx context.Context, wpSiteIDs []string, actor, ip string) (map[string]any, error) {
	if s.priv == nil {
		return nil, errors.New("priv helper not connected")
	}
	cleaned := make([]string, 0, len(wpSiteIDs))
	seen := make(map[string]bool, len(wpSiteIDs))
	for _, raw := range wpSiteIDs {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if !reEdgeSiteID.MatchString(id) {
			return nil, fmt.Errorf("%w: invalid wp site id %q", ErrInvalidInput, id)
		}
		if !seen[id] {
			seen[id] = true
			cleaned = append(cleaned, id)
		}
	}
	if len(cleaned) > 64 {
		return nil, fmt.Errorf("%w: at most 64 wp_site_ids allowed", ErrInvalidInput)
	}
	args := map[string]any{}
	if len(cleaned) > 0 {
		args["wp_site_ids"] = cleaned
	}
	res, err := s.priv.Call(ctx, "litehttpd.ols_audit", args)
	result := "success"
	if err != nil {
		result = "failed"
	}
	if s.audit != nil {
		_ = s.audit.Write(ctx, audit.Event{
			User:   actor,
			IP:     ip,
			Action: "litehttpd.ols_audit.run",
			Target: "ols_config",
			Result: result,
			Extra:  map[string]any{"wp_site_count": len(cleaned)},
		})
	}
	return res, err
}

// GetGlobalConfig fetches the LiteHTTPD global configuration and current SHA-256 via llstack-priv.
func (s *Service) GetGlobalConfig(ctx context.Context) (map[string]any, error) {
	if s.priv == nil {
		return nil, errors.New("priv helper not connected")
	}
	return s.priv.Call(ctx, "litehttpd.global_config_get", map[string]any{})
}

// SaveGlobalConfig updates the LiteHTTPD global configuration via llstack-priv.
// Callers must pass expected_sha256 (64 lowercase hex) for optimistic concurrency control.
func (s *Service) SaveGlobalConfig(ctx context.Context, payload map[string]any, actor, ip string) (map[string]any, error) {
	if s.priv == nil {
		return nil, errors.New("priv helper not connected")
	}
	if payload == nil {
		return nil, fmt.Errorf("%w: global config payload is required", ErrInvalidInput)
	}
	expectedSHA, _ := payload["expected_sha256"].(string)
	if !reEdgeSHA256.MatchString(expectedSHA) {
		return nil, fmt.Errorf("%w: expected_sha256 (64 lowercase hex) is required", ErrInvalidInput)
	}
	args := make(map[string]any, len(payload))
	for k, v := range payload {
		args[k] = v
	}
	res, err := s.priv.Call(ctx, "litehttpd.global_config_put", args)
	result := "success"
	if err != nil {
		result = "failed"
	}
	if s.audit != nil {
		newSHA, _ := res["sha256"].(string)
		_ = s.audit.Write(ctx, audit.Event{
			User:   actor,
			IP:     ip,
			Action: "litehttpd.global_config.update",
			Target: "global_config",
			Result: result,
			Extra: map[string]any{
				"expected_sha256": expectedSHA,
				"sha256":          newSHA,
			},
		})
	}
	if err != nil {
		return nil, wrapPrivMutationErr("litehttpd.global_config_put", err)
	}
	return res, nil
}
