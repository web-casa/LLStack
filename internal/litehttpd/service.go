package litehttpd

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/privclient"
	"github.com/web-casa/llstack-panel/internal/store"
)

// privCaller abstracts llstack-priv calls for clean unit testing.
type privCaller interface {
	Call(ctx context.Context, op string, args map[string]any) (map[string]any, error)
}

var (
	reExplainHost  = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,253}$`)
	allowedMethods = map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "DELETE": true, "OPTIONS": true, "PATCH": true}

	sensitiveExplainHeaders = map[string]bool{
		"authorization":        true,
		"proxy-authorization":  true,
		"cookie":               true,
		"set-cookie":           true,
		"x-api-key":            true,
		"signature":            true,
		"signature-input":      true,
		"x-litehttpd-edgeauth": true,
	}
)

const (
	explainMaxAuthHeaderBytes = 2048
	explainMaxHeaders         = 16
	explainMaxHeaderLineBytes = 512
	explainMaxTotalHdrBytes   = 512
)

func isSensitiveExplainHeader(name string) bool {
	lower := strings.ToLower(name)
	if sensitiveExplainHeaders[lower] {
		return true
	}
	return strings.HasPrefix(lower, "x-litehttpd-edgeauth-")
}

// ExplainRequest defines a request simulation query for litehttpd-explain.
type ExplainRequest struct {
	URI               string   `json:"uri"`
	Method            string   `json:"method"`
	Host              string   `json:"host"`
	IP                string   `json:"ip"`
	UA                string   `json:"ua"`
	HTTPS             bool     `json:"https"`
	SimHTTPFails      int      `json:"sim_http_fails"`
	SimChallengeFails int      `json:"sim_challenge_fails"`
	SimPowCleared     bool     `json:"sim_pow_cleared"`
	AuthHeader        string   `json:"auth_header,omitempty"`
	Headers           []string `json:"headers,omitempty"`
	UseBotBundle      bool     `json:"use_bot_bundle,omitempty"`
}

// Validate normalizes and strictly checks ExplainRequest fields before IPC.
func (r *ExplainRequest) Validate() error {
	if r.URI == "" {
		r.URI = "/"
	}
	if !strings.HasPrefix(r.URI, "/") || len(r.URI) > 1024 || hasControlRune(r.URI) {
		return fmt.Errorf("%w: uri must start with '/' and contain no control characters", ErrInvalidInput)
	}
	if r.Method == "" {
		r.Method = "GET"
	}
	r.Method = strings.ToUpper(r.Method)
	if !allowedMethods[r.Method] {
		return fmt.Errorf("%w: unsupported method %q", ErrInvalidInput, r.Method)
	}
	if r.Host == "" {
		r.Host = "localhost"
	}
	if !reExplainHost.MatchString(r.Host) {
		return fmt.Errorf("%w: invalid host %q", ErrInvalidInput, r.Host)
	}
	if r.IP == "" {
		r.IP = "127.0.0.1"
	}
	if net.ParseIP(r.IP) == nil {
		return fmt.Errorf("%w: invalid ip %q", ErrInvalidInput, r.IP)
	}
	if len(r.UA) > 256 || hasControlRune(r.UA) {
		return fmt.Errorf("%w: invalid user-agent", ErrInvalidInput)
	}
	if r.SimHTTPFails < 0 || r.SimHTTPFails > 10000 {
		return fmt.Errorf("%w: sim_http_fails out of bounds (0..10000)", ErrInvalidInput)
	}
	if r.SimChallengeFails < 0 || r.SimChallengeFails > 1000 {
		return fmt.Errorf("%w: sim_challenge_fails out of bounds (0..1000)", ErrInvalidInput)
	}
	if r.AuthHeader != "" {
		if hasControlRune(r.AuthHeader) || len(r.AuthHeader) > explainMaxAuthHeaderBytes {
			return fmt.Errorf("%w: auth_header must be <= %d bytes with no control characters or newlines", ErrInvalidInput, explainMaxAuthHeaderBytes)
		}
		trimmed := strings.TrimSpace(r.AuthHeader)
		if trimmed == "" {
			r.AuthHeader = ""
		} else {
			r.AuthHeader = trimmed
		}
	}
	if len(r.Headers) > explainMaxHeaders {
		return fmt.Errorf("%w: at most %d custom headers allowed", ErrInvalidInput, explainMaxHeaders)
	}
	if len(r.Headers) > 0 {
		cleaned := make([]string, 0, len(r.Headers))
		totalBytes := 0
		for i, raw := range r.Headers {
			if hasControlRune(raw) || len(raw) > explainMaxHeaderLineBytes {
				return fmt.Errorf("%w: headers[%d] must be <= %d bytes with no control characters or newlines", ErrInvalidInput, i, explainMaxHeaderLineBytes)
			}
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" {
				continue
			}
			parts := strings.SplitN(trimmed, ":", 2)
			if len(parts) != 2 {
				return fmt.Errorf("%w: headers[%d] must use 'Name: Value' format", ErrInvalidInput, i)
			}
			name := parts[0]
			if !isValidHTTPHeaderToken(name) {
				return fmt.Errorf("%w: headers[%d] has invalid HTTP header name %q", ErrInvalidInput, i, name)
			}
			if isSensitiveExplainHeader(name) {
				return fmt.Errorf("%w: headers[%d] disallows sensitive header %q (use auth_header for Authorization)", ErrInvalidInput, i, name)
			}
			val := strings.TrimSpace(parts[1])
			entry := name + ": " + val
			totalBytes += len(entry)
			if totalBytes > explainMaxTotalHdrBytes {
				return fmt.Errorf("%w: total headers length exceeds %d bytes", ErrInvalidInput, explainMaxTotalHdrBytes)
			}
			cleaned = append(cleaned, entry)
		}
		r.Headers = cleaned
	}
	return nil
}

const siteLockShards = 64

// Service coordinates unprivileged LiteHTTPD audit, explain, and BotChallenge config.
type Service struct {
	store     *store.Store
	priv      privCaller
	audit     *audit.Service
	siteLocks [siteLockShards]sync.Mutex
}

func validateSiteID(siteID string) error {
	if !reEdgeSiteID.MatchString(siteID) {
		return fmt.Errorf("%w: invalid site id %q", ErrInvalidInput, siteID)
	}
	return nil
}

// lockSite serializes all .htaccess read-merge-audit-write-persist-resign operations
// and EdgeAuth key mutations using a fixed 64-shard mutex array indexed by FNV-32a(siteID).
func (s *Service) lockSite(siteID string) func() {
	h := fnv.New32a()
	_, _ = h.Write([]byte(siteID))
	m := &s.siteLocks[h.Sum32()%siteLockShards]
	m.Lock()
	return m.Unlock
}

func isConflictError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrConflict) {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "conflict") ||
		strings.Contains(lower, "sha256 mismatch") ||
		strings.Contains(lower, "changed before signing") ||
		strings.Contains(lower, "changed concurrently") ||
		strings.Contains(lower, "modified concurrently")
}

func wrapPrivMutationErr(prefix string, err error) error {
	if err == nil {
		return nil
	}
	if isConflictError(err) {
		return fmt.Errorf("%w: %v", ErrConflict, err)
	}
	if strings.Contains(strings.ToLower(err.Error()), "rejected") {
		return fmt.Errorf("%w: %v", ErrAuditRejected, err)
	}
	return fmt.Errorf("%s: %w", prefix, err)
}

func (s *Service) rollbackHtaccess(ctx context.Context, siteID, existing string, exists bool, writtenContent string, writeRes map[string]any) error {
	if s.priv == nil {
		return nil
	}
	rbSHA, _ := writeRes["sha256"].(string)
	if !reEdgeSHA256.MatchString(rbSHA) {
		sum := sha256.Sum256([]byte(writtenContent))
		rbSHA = hex.EncodeToString(sum[:])
	}
	rbContent := existing
	if !exists {
		rbContent = ""
	}
	rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	_, err := s.priv.Call(rbCtx, "litehttpd.htaccess_update", map[string]any{
		"site":            siteID,
		"content":         rbContent,
		"strict":          false,
		"expected_sha256": rbSHA,
	})
	return err
}

func (s *Service) persistSettingCASOrRollback(
	ctx context.Context,
	siteID, key, label string,
	prevRaw string, prevExisted bool, newValue string,
	existing string, exists bool, merged string, writeRes map[string]any,
) error {
	if s.store == nil {
		return nil
	}
	ok, err := s.store.SetSettingCAS(ctx, key, prevRaw, prevExisted, newValue)
	if err != nil {
		rbErr := s.rollbackHtaccess(ctx, siteID, existing, exists, merged, writeRes)
		if rbErr != nil {
			return fmt.Errorf("persist %s setting: %w (htaccess rollback error: %v)", label, err, rbErr)
		}
		return fmt.Errorf("persist %s setting: %w", label, err)
	}
	if !ok {
		rbErr := s.rollbackHtaccess(ctx, siteID, existing, exists, merged, writeRes)
		if rbErr != nil {
			return fmt.Errorf("%w: concurrent %s update detected (htaccess rollback error: %v)", ErrConflict, label, rbErr)
		}
		return fmt.Errorf("%w: concurrent %s update detected", ErrConflict, label)
	}
	return nil
}

func htaccessExpectedSHA(existing string, exists bool) string {
	if !exists {
		return "absent"
	}
	sum := sha256.Sum256([]byte(existing))
	return hex.EncodeToString(sum[:])
}

// NewService creates a LiteHTTPD feature service backed by llstack-priv.
func NewService(st *store.Store, p *privclient.Client, au *audit.Service) *Service {
	var caller privCaller
	if p != nil {
		caller = p
	}
	return &Service{store: st, priv: caller, audit: au}
}

// NewServiceWithCaller allows tests to inject a mock privCaller.
func NewServiceWithCaller(st *store.Store, p privCaller, au *audit.Service) *Service {
	return &Service{store: st, priv: p, audit: au}
}

// AuditSite runs `litehttpd-audit --format json [--strict]` inside the site's UID sandbox.
func (s *Service) AuditSite(ctx context.Context, siteID string, strict bool) (map[string]any, error) {
	if err := validateSiteID(siteID); err != nil {
		return nil, err
	}
	if s.priv == nil {
		return nil, fmt.Errorf("litehttpd audit unavailable: priv helper not connected")
	}
	return s.priv.Call(ctx, "litehttpd.audit", map[string]any{
		"site":   siteID,
		"strict": strict,
	})
}

// AuditSiteStrictCheck satisfies ols.SiteAuditor for the 6-step config pipeline (fail-closed).
func (s *Service) AuditSiteStrictCheck(ctx context.Context, siteID string) error {
	if s.priv == nil {
		return errors.New("litehttpd-audit unavailable: priv helper not connected")
	}
	data, err := s.AuditSite(ctx, siteID, true)
	if err != nil {
		return err
	}
	passed, _ := data["passed"].(bool)
	if !passed {
		raw, _ := data["raw"].(string)
		if len(raw) > 512 {
			raw = raw[:512] + "..."
		}
		return fmt.Errorf("%w: site %s: %s", ErrAuditRejected, siteID, raw)
	}
	return nil
}

// ExplainRequest runs `litehttpd-explain --format json` inside the site's UID sandbox.
func (s *Service) ExplainRequest(ctx context.Context, siteID string, req ExplainRequest) (map[string]any, error) {
	if err := validateSiteID(siteID); err != nil {
		return nil, err
	}
	if s.priv == nil {
		return nil, fmt.Errorf("litehttpd explain unavailable: priv helper not connected")
	}
	if req.Host == "" && s.store != nil {
		if st, err := s.store.GetSite(ctx, siteID); err == nil && st != nil {
			req.Host = st.Name
		}
	}
	if err := req.Validate(); err != nil {
		return nil, err
	}
	args := map[string]any{
		"site":   siteID,
		"uri":    req.URI,
		"method": req.Method,
		"host":   req.Host,
		"ip":     req.IP,
		"https":  req.HTTPS,
	}
	if req.UA != "" {
		args["ua"] = req.UA
	}
	if req.SimHTTPFails > 0 {
		args["sim_http_fails"] = req.SimHTTPFails
	}
	if req.SimChallengeFails > 0 {
		args["sim_challenge_fails"] = req.SimChallengeFails
	}
	if req.SimPowCleared {
		args["sim_pow_cleared"] = true
	}
	if req.AuthHeader != "" {
		// Passed strictly via IPC JSON to priv helper; never put on argv or in audit logs.
		args["auth_header"] = req.AuthHeader
	}
	if len(req.Headers) > 0 {
		args["headers"] = req.Headers
	}
	if req.UseBotBundle {
		args["use_bot_bundle"] = true
	}
	return s.priv.Call(ctx, "litehttpd.explain", args)
}

func botChallengeSettingKey(siteID string) string {
	return "litehttpd.bot_challenge." + siteID
}

// GetBotChallenge returns the site's persisted BotChallenge config.
// SQLite desired state is authoritative; .htaccess is parsed ONLY when no DB record
// exists yet (!ok), preventing tenants from spoofing panel state when DB rows exist.
func (s *Service) GetBotChallenge(ctx context.Context, siteID string) (BotChallengeConfig, string, error) {
	if err := validateSiteID(siteID); err != nil {
		return DefaultBotChallenge(), "", err
	}
	cfg := DefaultBotChallenge()
	hasPersisted := false
	if s.store != nil {
		raw, ok, err := s.store.GetSetting(ctx, botChallengeSettingKey(siteID))
		if err != nil {
			return cfg, "", fmt.Errorf("load bot_challenge setting: %w", err)
		}
		if ok {
			if raw == "" {
				return cfg, "", fmt.Errorf("corrupt bot_challenge setting for site %s: empty value", siteID)
			}
			var parsed BotChallengeConfig
			if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
				return cfg, "", fmt.Errorf("corrupt bot_challenge setting for site %s: %w", siteID, err)
			}
			norm, err := parsed.NormalizeAndValidate()
			if err != nil {
				return cfg, "", fmt.Errorf("invalid persisted bot_challenge setting for site %s: %w", siteID, err)
			}
			cfg = norm
			hasPersisted = true
		}
	}
	if !hasPersisted {
		if htaccess, exists, err := s.readSiteHtaccess(ctx, siteID); err == nil && exists && strings.Contains(htaccess, blockStart) {
			cfg = ParseBotChallengeBlock(htaccess)
		}
	}
	block, err := RenderBotChallengeBlock(cfg)
	if err != nil {
		return DefaultBotChallenge(), "", fmt.Errorf("render bot_challenge block: %w", err)
	}
	return cfg, block, nil
}

// SaveBotChallenge validates the 5D BotChallenge config, safely reads existing .htaccess
// (aborting on any non-ENOENT error so custom user rules are never silently wiped),
// merges the managed block, validates via unprivileged `litehttpd-audit --strict`,
// atomically installs via `os.OpenRoot`, and persists desired state via CAS + audit entry.
func (s *Service) SaveBotChallenge(ctx context.Context, siteID string, cfg BotChallengeConfig, actor, ip string) (BotChallengeConfig, map[string]any, error) {
	if err := validateSiteID(siteID); err != nil {
		return cfg, nil, err
	}
	if s.priv == nil {
		return cfg, nil, fmt.Errorf("priv helper not connected")
	}
	norm, err := cfg.NormalizeAndValidate()
	if err != nil {
		return cfg, nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	block, err := RenderBotChallengeBlock(norm)
	if err != nil {
		return cfg, nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	unlock := s.lockSite(siteID)
	defer unlock()

	existing, exists, err := s.readSiteHtaccess(ctx, siteID)
	if err != nil {
		return norm, nil, fmt.Errorf("read existing .htaccess before merge (aborted to protect user rules): %w", err)
	}
	if HasHtaccessDetectionOnly(existing) {
		return norm, nil, ErrModSecDetectionOnlyBlocked
	}
	key := botChallengeSettingKey(siteID)
	var prevRaw string
	var prevExisted bool
	if s.store != nil {
		prevRaw, prevExisted, err = s.store.GetSetting(ctx, key)
		if err != nil {
			return norm, nil, fmt.Errorf("load bot_challenge setting: %w", err)
		}
	}
	merged, err := MergeManagedBlock(existing, block)
	if err != nil {
		return norm, nil, err
	}
	if len(merged) > htaccessMaxBytes {
		return norm, nil, fmt.Errorf("%w: merged .htaccess exceeds %d byte limit", ErrInvalidInput, htaccessMaxBytes)
	}

	res, err := s.priv.Call(ctx, "litehttpd.htaccess_update", map[string]any{
		"site":            siteID,
		"content":         merged,
		"strict":          true,
		"expected_sha256": htaccessExpectedSHA(existing, exists),
	})
	if err != nil {
		return norm, nil, wrapPrivMutationErr("apply bot_challenge .htaccess", err)
	}
	if s.store != nil {
		b, err := json.Marshal(norm)
		if err != nil {
			_ = s.rollbackHtaccess(ctx, siteID, existing, exists, merged, res)
			return norm, nil, fmt.Errorf("marshal bot_challenge setting: %w", err)
		}
		if err := s.persistSettingCASOrRollback(ctx, siteID, key, "bot_challenge", prevRaw, prevExisted, string(b), existing, exists, merged, res); err != nil {
			return norm, nil, err
		}
	}
	if resignErr := s.autoResignIfActive(ctx, siteID, actor, ip); resignErr != nil {
		return norm, res, fmt.Errorf("bot_challenge saved, but automatic policy re-sign failed: %w", resignErr)
	}
	if s.audit != nil {
		sha, _ := res["sha256"].(string)
		if err := s.audit.Write(ctx, audit.Event{
			User:   actor,
			IP:     ip,
			Action: "litehttpd.bot_challenge.update",
			Target: siteID,
			Result: "success",
			Extra: map[string]any{
				"enabled":  norm.Enabled,
				"mode":     norm.Mode,
				"provider": norm.Provider,
				"preset":   norm.Preset,
				"sha256":   sha,
			},
		}); err != nil {
			return norm, res, fmt.Errorf("record bot_challenge audit entry: %w", err)
		}
	}
	return norm, res, nil
}

// ConfConvRequest holds an Apache httpd.conf / VirtualHost snippet to convert via litehttpd-confconv.
type ConfConvRequest struct {
	ApacheConf string `json:"apache_conf"`
	PortMap    string `json:"portmap,omitempty"`
}

// ConvertApacheConfig runs `litehttpd-confconv` in an unprivileged sandbox via llstack-priv
// and returns generated listeners.conf, vhosts.conf, and per-vhost vhconf.conf previews.
func (s *Service) ConvertApacheConfig(ctx context.Context, req ConfConvRequest, actor, ip string) (map[string]any, error) {
	if s.priv == nil {
		return nil, fmt.Errorf("litehttpd confconv unavailable: priv helper not connected")
	}
	if strings.TrimSpace(req.ApacheConf) == "" {
		return nil, fmt.Errorf("%w: apache_conf is required", ErrInvalidInput)
	}
	args := map[string]any{
		"apache_conf": req.ApacheConf,
	}
	if strings.TrimSpace(req.PortMap) != "" {
		args["portmap"] = strings.TrimSpace(req.PortMap)
	}
	res, err := s.priv.Call(ctx, "litehttpd.confconv", args)
	if err != nil {
		if strings.Contains(err.Error(), "Include") || strings.Contains(err.Error(), "invalid") || strings.Contains(err.Error(), "required") || strings.Contains(err.Error(), "exceeds") || strings.Contains(err.Error(), "port out of range") {
			return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		return nil, err
	}
	if s.audit != nil {
		passed, _ := res["passed"].(bool)
		result := "success"
		if !passed {
			result = "failed"
		}
		_ = s.audit.Write(ctx, audit.Event{
			User:   actor,
			IP:     ip,
			Action: "litehttpd.confconv.preview",
			Target: "apache_migration",
			Result: result,
			Extra: map[string]any{
				"input_bytes": len(req.ApacheConf),
				"portmap":     req.PortMap,
				"passed":      passed,
			},
		})
	}
	return res, nil
}

// readSiteHtaccess distinguishes "file does not exist" (exists=false, err=nil) from
// genuine transport/permission/decode failures (err!=nil) so callers never wipe custom rules.
func (s *Service) readSiteHtaccess(ctx context.Context, siteID string) (string, bool, error) {
	if s.priv == nil {
		return "", false, errors.New("priv helper not connected")
	}
	data, err := s.priv.Call(ctx, "file.op", map[string]any{
		"site":  siteID,
		"verb":  "read",
		"paths": []string{".htaccess"},
	})
	if err != nil {
		lower := strings.ToLower(err.Error())
		if strings.Contains(lower, "no such file") || strings.Contains(lower, "does not exist") {
			return "", false, nil
		}
		return "", false, err
	}
	b64, _ := data["content_b64"].(string)
	if b64 == "" {
		return "", true, nil
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", true, fmt.Errorf("decode .htaccess content: %w", err)
	}
	return string(raw), true, nil
}
