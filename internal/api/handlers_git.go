package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/auth"
	"github.com/web-casa/llstack-panel/internal/git"
	"github.com/web-casa/llstack-panel/internal/store"
)

const (
	gitWebhookMaxBodyBytes = 1 << 20 // 1 MiB
	gitWebhookCooldown     = 10 * time.Second
	gitWebhookDeliveryTTL  = 15 * time.Minute
)

func (s *Server) decryptGitField(val string) string {
	if val == "" || s.deps.Cipher == nil {
		return val
	}
	dec, err := s.deps.Cipher.DecryptSetting(val)
	if err != nil {
		return val
	}
	return dec
}

func (s *Server) encryptGitField(val string) (string, error) {
	if val == "" || s.deps.Cipher == nil {
		return val, nil
	}
	return s.deps.Cipher.EncryptSetting(val)
}

func maskWebhookSecret(sec string) string {
	if len(sec) <= 4 {
		return "****"
	}
	return strings.Repeat("*", len(sec)-4) + sec[len(sec)-4:]
}

func (s *Server) handleGitGet(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	siteID := r.PathValue("id")

	g, err := s.deps.Store.GetGitDeployment(r.Context(), siteID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusOK, map[string]any{"configured": false})
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	plainRepo := s.decryptGitField(g.RepoURL)
	redactedRepo, hasCreds := git.RedactRepoURL(plainRepo)
	plainSecret := s.decryptGitField(g.WebhookSecret)

	writeJSON(w, http.StatusOK, map[string]any{
		"configured":            true,
		"repo_url":              redactedRepo,
		"has_repo_credentials":  hasCreds,
		"branch":                g.Branch,
		"deploy_path":           g.DeployPath,
		"deploy_script":         g.DeployScript,
		"has_webhook_secret":    plainSecret != "",
		"webhook_secret_masked": maskWebhookSecret(plainSecret),
		"last_deployed_at":      g.LastDeployedAt,
		"status":                g.Status,
	})
}

func (s *Server) handleGitSetup(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	siteID := r.PathValue("id")

	st, err := s.deps.Store.GetSite(r.Context(), siteID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if st == nil {
		writeErr(w, http.StatusNotFound, "site not found")
		return
	}

	var req struct {
		RepoURL      string `json:"repo_url"`
		Branch       string `json:"branch"`
		DeployPath   string `json:"deploy_path"`
		DeployScript string `json:"deploy_script"`
		RotateSecret bool   `json:"rotate_secret"`
	}
	if !decodeBody(w, r, &req) {
		return
	}

	existing, exErr := s.deps.Store.GetGitDeployment(r.Context(), siteID)
	repoURL := strings.TrimSpace(req.RepoURL)
	if exErr == nil && existing != nil {
		prevPlainRepo := s.decryptGitField(existing.RepoURL)
		prevRedacted, hasCreds := git.RedactRepoURL(prevPlainRepo)
		if hasCreds && repoURL == prevRedacted {
			// Preserve existing stored credentials when user updates branch/path/script only.
			repoURL = prevPlainRepo
		}
	}

	branch := strings.TrimSpace(req.Branch)
	deployPath := strings.TrimSpace(req.DeployPath)
	if deployPath == "" {
		deployPath = "/"
	}
	if err := git.ValidateConfig(repoURL, branch, deployPath); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	id, err := auth.RandHex(16)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "entropy unavailable")
		return
	}
	plainSecret, err := auth.RandHex(24)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "entropy unavailable")
		return
	}
	secretRotated := true
	if exErr == nil && existing != nil {
		id = existing.ID
		if !req.RotateSecret {
			plainSecret = s.decryptGitField(existing.WebhookSecret)
			secretRotated = false
		}
	}

	encRepo, err := s.encryptGitField(repoURL)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to encrypt repository url")
		return
	}
	encSecret, err := s.encryptGitField(plainSecret)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to encrypt webhook secret")
		return
	}

	g := &store.GitDeployment{
		ID:            id,
		SiteID:        siteID,
		RepoURL:       encRepo,
		Branch:        branch,
		DeployPath:    deployPath,
		DeployScript:  req.DeployScript,
		WebhookSecret: encSecret,
		Status:        "pending",
	}

	if err := s.deps.Store.UpsertGitDeployment(r.Context(), g); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	resp := map[string]any{
		"ok":                    true,
		"has_webhook_secret":    plainSecret != "",
		"webhook_secret_masked": maskWebhookSecret(plainSecret),
	}
	if secretRotated {
		resp["webhook_secret"] = plainSecret
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleGitDeploy(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	siteID := r.PathValue("id")
	ip := clientIP(r)

	if s.deps.Git == nil {
		writeErr(w, http.StatusServiceUnavailable, "git service unavailable")
		return
	}
	s.goSafe("git.deploy."+siteID, func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		err := s.deps.Git.Deploy(ctx, siteID)
		if s.deps.Audit != nil {
			res := "success"
			if err != nil {
				res = "failed"
			}
			_ = s.deps.Audit.Write(ctx, audit.Event{
				User:   u.Username,
				IP:     ip,
				Action: "git.deploy",
				Target: siteID,
				Result: res,
			})
		}
	})

	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": "deploying"})
}

func (s *Server) handleGitDelete(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	siteID := r.PathValue("id")

	if err := s.deps.Store.DeleteGitDeployment(r.Context(), siteID); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func verifyGitWebhookAuth(secret string, body []byte, r *http.Request) bool {
	// GitHub / Gitea style HMAC-SHA256 signature header: "sha256=<hex>"
	if sigHdr := strings.TrimSpace(r.Header.Get("X-Hub-Signature-256")); sigHdr != "" {
		if !strings.HasPrefix(sigHdr, "sha256=") {
			return false
		}
		gotHex := strings.TrimPrefix(sigHdr, "sha256=")
		gotBytes, err := hex.DecodeString(gotHex)
		if err != nil || len(gotBytes) != sha256.Size {
			return false
		}
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		return hmac.Equal(gotBytes, mac.Sum(nil))
	}
	// GitLab style shared secret header: constant-time compare
	if glTok := strings.TrimSpace(r.Header.Get("X-Gitlab-Token")); glTok != "" {
		return subtle.ConstantTimeCompare([]byte(glTok), []byte(secret)) == 1
	}
	return false
}

// handleGitWebhookSite is the preferred secret-free webhook endpoint:
// POST /api/v1/sites/{id}/webhooks/git (authenticates via X-Hub-Signature-256 HMAC or X-Gitlab-Token).
func (s *Server) handleGitWebhookSite(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("id")
	if siteID == "" {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, gitWebhookMaxBodyBytes+1))
	if err != nil || len(body) > gitWebhookMaxBodyBytes {
		writeErr(w, http.StatusRequestEntityTooLarge, "webhook payload too large")
		return
	}
	g, err := s.deps.Store.GetGitDeployment(r.Context(), siteID)
	if err != nil || g == nil {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	plainSecret := s.decryptGitField(g.WebhookSecret)
	if len(plainSecret) < 16 {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	s.dispatchGitWebhook(w, r, g, plainSecret, body)
}

// handleGitWebhook is the legacy path-secret webhook route (kept for backwards compatibility;
// still requires X-Hub-Signature-256 or X-Gitlab-Token).
func (s *Server) handleGitWebhook(w http.ResponseWriter, r *http.Request) {
	// Rate-limit legacy path-secret endpoint by client IP to prevent O(N) secret-decryption CPU amplification.
	ipKey := "git-legacy:" + clientIP(r)
	if s.throttle != nil && !s.throttle.Check(ipKey) {
		writeErr(w, http.StatusTooManyRequests, "too many webhook attempts; retry later")
		return
	}
	secret := r.PathValue("secret")
	if len(secret) < 16 {
		if s.throttle != nil {
			s.throttle.Record(ipKey)
		}
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, gitWebhookMaxBodyBytes+1))
	if err != nil || len(body) > gitWebhookMaxBodyBytes {
		writeErr(w, http.StatusRequestEntityTooLarge, "webhook payload too large")
		return
	}

	var matched *store.GitDeployment
	var matchedSecret string
	all, err := s.deps.Store.ListGitDeployments(r.Context())
	if err == nil {
		for i := range all {
			cand := s.decryptGitField(all[i].WebhookSecret)
			if len(cand) >= 16 && subtle.ConstantTimeCompare([]byte(cand), []byte(secret)) == 1 {
				gCopy := all[i]
				matched = &gCopy
				matchedSecret = cand
				break
			}
		}
	}
	if matched == nil {
		if s.throttle != nil {
			s.throttle.Record(ipKey)
		}
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	if s.throttle != nil {
		s.throttle.Reset(ipKey)
	}
	s.dispatchGitWebhook(w, r, matched, matchedSecret, body)
}

func (s *Server) dispatchGitWebhook(w http.ResponseWriter, r *http.Request, g *store.GitDeployment, plainSecret string, body []byte) {
	// Enforce provider signature (X-Hub-Signature-256 HMAC or X-Gitlab-Token) to prevent URL-only replay.
	if !verifyGitWebhookAuth(plainSecret, body, r) {
		if s.deps.Audit != nil {
			_ = s.deps.Audit.Write(r.Context(), audit.Event{
				User:   "webhook",
				IP:     clientIP(r),
				Action: "git.webhook",
				Target: g.SiteID,
				Result: "failed",
				Extra:  map[string]any{"reason": "invalid_signature"},
			})
		}
		writeErr(w, http.StatusUnauthorized, "missing or invalid webhook signature (X-Hub-Signature-256 or X-Gitlab-Token required)")
		return
	}

	now := time.Now()
	deliveryID := strings.TrimSpace(r.Header.Get("X-GitHub-Delivery"))
	if deliveryID == "" {
		deliveryID = strings.TrimSpace(r.Header.Get("X-Gitlab-Event-UUID"))
	}
	// If provider delivery ID header is omitted, fall back to a deterministic body SHA-256 key
	// so captured signed payloads cannot bypass deduplication simply by stripping the header.
	if deliveryID == "" {
		sum := sha256.Sum256(body)
		deliveryID = "sha256:" + hex.EncodeToString(sum[:16])
	}

	s.webhookMu.Lock()
	for id, ts := range s.webhookSeenDeliv {
		if now.Sub(ts) > gitWebhookDeliveryTTL {
			delete(s.webhookSeenDeliv, id)
		}
	}
	if deliveryID != "" {
		if _, dup := s.webhookSeenDeliv[g.SiteID+":"+deliveryID]; dup {
			s.webhookMu.Unlock()
			writeErr(w, http.StatusConflict, "duplicate webhook delivery ignored")
			return
		}
	}
	// Check cooldown BEFORE recording deliveryID as seen so 429 rate-limited deliveries remain retryable.
	if last, ok := s.webhookLastRun[g.SiteID]; ok && now.Sub(last) < gitWebhookCooldown {
		s.webhookMu.Unlock()
		writeErr(w, http.StatusTooManyRequests, "webhook rate limit exceeded; retry shortly")
		return
	}
	if deliveryID != "" {
		s.webhookSeenDeliv[g.SiteID+":"+deliveryID] = now
	}
	s.webhookLastRun[g.SiteID] = now
	s.webhookMu.Unlock()

	ip := clientIP(r)
	if s.deps.Git != nil {
		s.goSafe("git.webhook."+g.SiteID, func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			defer cancel()
			deployErr := s.deps.Git.Deploy(ctx, g.SiteID)
			if s.deps.Audit != nil {
				res := "success"
				if deployErr != nil {
					res = "failed"
				}
				_ = s.deps.Audit.Write(ctx, audit.Event{
					User:   "webhook",
					IP:     ip,
					Action: "git.webhook",
					Target: g.SiteID,
					Result: res,
					Extra:  map[string]any{"delivery_id": deliveryID},
				})
			}
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Deploy triggered"})
}
