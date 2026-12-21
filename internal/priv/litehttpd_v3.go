package priv

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

const (
	maxOLSAuditWPSites = 64
	edgeJWTSecretMin   = 32
	edgeJWTSecretMax   = 4096
)

var reEdgeJWTSecretID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

type litehttpdOLSAuditArgs struct {
	WPSiteIDs []string `json:"wp_site_ids,omitempty"`
}

type edgeJWTSecretSyncArgs struct {
	Site     string `json:"site"`
	SecretID string `json:"secret_id"`
	Secret   string `json:"secret"`
}

type edgeJWTSecretDeleteArgs struct {
	Site     string `json:"site"`
	SecretID string `json:"secret_id"`
}

type litehttpdGlobalConfigPutArgs struct {
	Config         GlobalModConfig `json:"config"`
	ExpectedSHA256 string          `json:"expected_sha256"`
	Reload         *bool           `json:"reload,omitempty"`
}

func validateOLSAuditArgs(cfg *runtimeCfg, raw json.RawMessage) (litehttpdOLSAuditArgs, error) {
	var a litehttpdOLSAuditArgs
	if len(raw) > 0 && string(raw) != "null" && string(raw) != "{}" {
		if err := strictDecode(raw, &a); err != nil {
			return a, fmt.Errorf("litehttpd.ols_audit: %w", err)
		}
	}
	if len(a.WPSiteIDs) > maxOLSAuditWPSites {
		return a, fmt.Errorf("litehttpd.ols_audit: too many wp_site_ids (max %d)", maxOLSAuditWPSites)
	}
	seen := make(map[string]bool, len(a.WPSiteIDs))
	clean := make([]string, 0, len(a.WPSiteIDs))
	for _, id := range a.WPSiteIDs {
		if !reSiteID.MatchString(id) {
			return a, fmt.Errorf("litehttpd.ols_audit: invalid site id %q", id)
		}
		if err := cfg.registry.VerifySiteBinding(id, "www-"+id, ""); err != nil {
			return a, fmt.Errorf("litehttpd.ols_audit: %w", err)
		}
		if !seen[id] {
			seen[id] = true
			clean = append(clean, id)
		}
	}
	a.WPSiteIDs = clean
	return a, nil
}

func validateEdgeJWTSecretSync(cfg *runtimeCfg, raw json.RawMessage) (edgeJWTSecretSyncArgs, error) {
	var a edgeJWTSecretSyncArgs
	if err := strictDecode(raw, &a); err != nil {
		return a, fmt.Errorf("litehttpd.edge_jwt_secret_sync: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return a, errors.New("litehttpd.edge_jwt_secret_sync: invalid site id")
	}
	if err := cfg.registry.VerifySiteBinding(a.Site, "www-"+a.Site, ""); err != nil {
		return a, fmt.Errorf("litehttpd.edge_jwt_secret_sync: %w", err)
	}
	if !reEdgeJWTSecretID.MatchString(a.SecretID) {
		return a, errors.New("litehttpd.edge_jwt_secret_sync: invalid secret_id (expected ^[a-z0-9][a-z0-9_-]{0,31}$)")
	}
	if len(a.Secret) < edgeJWTSecretMin || len(a.Secret) > edgeJWTSecretMax {
		return a, fmt.Errorf("litehttpd.edge_jwt_secret_sync: secret must be %d..%d bytes", edgeJWTSecretMin, edgeJWTSecretMax)
	}
	if hasControlChar(a.Secret) || strings.TrimSpace(a.Secret) == "" {
		return a, errors.New("litehttpd.edge_jwt_secret_sync: secret must be non-empty and contain no control characters")
	}
	id := detectOLSIdentity(cfg.getOLSConfPath())
	if id.WorkerVaultUnknown {
		return a, errors.New("litehttpd.edge_jwt_secret_sync: refused because workerVault state is unknown (config unreadable or unrecognized value); failing closed")
	}
	if id.WorkerVault {
		return a, errors.New("litehttpd.edge_jwt_secret_sync: refused because workerVault 1 is enabled; use eddsa:pub: asymmetric public-key verification instead of storing symmetric secrets on disk")
	}
	return a, nil
}

func validateEdgeJWTSecretDelete(cfg *runtimeCfg, raw json.RawMessage) (edgeJWTSecretDeleteArgs, error) {
	var a edgeJWTSecretDeleteArgs
	if err := strictDecode(raw, &a); err != nil {
		return a, fmt.Errorf("litehttpd.edge_jwt_secret_delete: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return a, errors.New("litehttpd.edge_jwt_secret_delete: invalid site id")
	}
	if err := cfg.registry.VerifySiteBinding(a.Site, "www-"+a.Site, ""); err != nil {
		return a, fmt.Errorf("litehttpd.edge_jwt_secret_delete: %w", err)
	}
	if !reEdgeJWTSecretID.MatchString(a.SecretID) {
		return a, errors.New("litehttpd.edge_jwt_secret_delete: invalid secret_id")
	}
	return a, nil
}

func validateGlobalConfigPutArgs(raw json.RawMessage) (litehttpdGlobalConfigPutArgs, error) {
	var a litehttpdGlobalConfigPutArgs
	if err := strictDecode(raw, &a); err != nil {
		return a, fmt.Errorf("litehttpd.global_config_put: %w", err)
	}
	sha := strings.ToLower(strings.TrimSpace(a.ExpectedSHA256))
	if len(sha) != 64 {
		return a, errors.New("litehttpd.global_config_put: expected_sha256 must be 64 hex characters")
	}
	for _, c := range sha {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return a, errors.New("litehttpd.global_config_put: expected_sha256 must be lowercase hex")
		}
	}
	a.ExpectedSHA256 = sha
	if err := ValidateGlobalModConfig(a.Config); err != nil {
		return a, fmt.Errorf("litehttpd.global_config_put: %w", err)
	}
	return a, nil
}
