package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/auth"
	"github.com/web-casa/llstack-panel/internal/store"
)

const (
	gitWebhookMaxBodyBytes  = 1 << 20 // 1 MiB
	gitWebhookCooldown      = 10 * time.Second
	gitWebhookDeliveryTTL   = 15 * time.Minute
)

func (s *Server) handleGitGet(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	siteID := r.PathValue("id")

	g, err := s.deps.Store.GetGitDeployment(r.Context(), siteID)
	if err != nil {
		if err == store.ErrNotFound {
			writeJSON(w, http.StatusOK, map[string]any{"configured": false})
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"configured":       true,
		"repo_url":         g.RepoURL,
		"branch":           g.Branch,
		"deploy_path":      g.DeployPath,
		"deploy_script":    g.DeployScript,
		"webhook_secret":   g.WebhookSecret,
		"last_deployed_at": g.LastDeployedAt,
		"status":           g.Status,
	})
}

func (s *Server) handleGitSetup(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	siteID := r.PathValue("id")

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

	id, err := auth.RandHex(16)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "entropy unavailable")
		return
	}
	secret, err := auth.RandHex(24)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "entropy unavailable")
		return
	}
	g := &store.GitDeployment{
		ID:            id,
		SiteID:        siteID,
		RepoURL:       req.RepoURL,
		Branch:        req.Branch,
		DeployPath:    req.DeployPath,
		DeployScript:  req.DeployScript,
		WebhookSecret: secret,
		Status:        "pending",
	}

	existing, err := s.deps.Store.GetGitDeployment(r.Context(), siteID)
	if err == nil {
		g.ID = existing.ID
		if !req.RotateSecret {
			g.WebhookSecret = existing.WebhookSecret
		}
	}

	if err := s.deps.Store.UpsertGitDeployment(r.Context(), g); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "webhook_secret": g.WebhookSecret})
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
	if err != nil || g == nil || len(g.WebhookSecret) < 16 {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	s.dispatchGitWebhook(w, r, g, body)
}

// handleGitWebhook is the legacy path-secret webhook route (kept for backwards compatibility;
// still requires X-Hub-Signature-256 or X-Gitlab-Token).
func (s *Server) handleGitWebhook(w http.ResponseWriter, r *http.Request) {
	secret := r.PathValue("secret")
	if len(secret) < 16 {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, gitWebhookMaxBodyBytes+1))
	if err != nil || len(body) > gitWebhookMaxBodyBytes {
		writeErr(w, http.StatusRequestEntityTooLarge, "webhook payload too large")
		return
	}

	g, err := s.deps.Store.GetGitDeploymentBySecret(r.Context(), secret)
	if err != nil || g == nil || subtle.ConstantTimeCompare([]byte(g.WebhookSecret), []byte(secret)) != 1 {
		writeErr(w, http.StatusForbidden, "forbidden")
		return
	}
	s.dispatchGitWebhook(w, r, g, body)
}

func (s *Server) dispatchGitWebhook(w http.ResponseWriter, r *http.Request, g *store.GitDeployment, body []byte) {
	// Enforce provider signature (X-Hub-Signature-256 HMAC or X-Gitlab-Token) to prevent URL-only replay.
	if !verifyGitWebhookAuth(g.WebhookSecret, body, r) {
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
