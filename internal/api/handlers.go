package api

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/auth"
	"github.com/web-casa/llstack-panel/internal/backup"
	"github.com/web-casa/llstack-panel/internal/fm"
	"github.com/web-casa/llstack-panel/internal/site"
	"github.com/web-casa/llstack-panel/internal/store"
)

// dummyArgon2Hash is verified on non-existent usernames to normalize login response timing.
var dummyArgon2Hash string

func init() {
	h, err := auth.HashPassword("llstack-dummy-timing-normalization-secret-2026")
	if err != nil {
		panic("api: failed to initialize dummy Argon2id hash: " + err.Error())
	}
	dummyArgon2Hash = h
}

// --- Health/Status ---

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	sites, err := s.deps.Store.ListSites(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	drifts, _ := s.deps.Store.ListOpenDriftEvents(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"db":          "ok",
		"site_count":  len(sites),
		"open_drifts": len(drifts),
		"time":        time.Now().UTC().Format(time.RFC3339),
	})
}

// --- Auth ---

const (
	maxLoginUsernameLen = 128
	maxLoginPasswordLen = 256
	maxLoginTOTPLen     = 16
	maxLoginInflightIP  = 2
	captchaCfgCacheTTL  = 2 * time.Second
)

func (s *Server) invalidateCaptchaConfigCache() {
	s.captchaCfgMu.Lock()
	s.captchaCfgCache = captchaCfgSnapshot{}
	s.captchaCfgMu.Unlock()
}

func (s *Server) effectiveCaptchaConfig(ctx context.Context) (provider, mode, difficulty string) {
	now := time.Now()
	s.captchaCfgMu.RLock()
	if now.Before(s.captchaCfgCache.expiresAt) {
		snap := s.captchaCfgCache
		s.captchaCfgMu.RUnlock()
		return snap.provider, snap.mode, snap.difficulty
	}
	s.captchaCfgMu.RUnlock()

	vals, err := s.deps.Store.GetSettings(ctx, "captcha_provider", "captcha_mode", "captcha_difficulty")
	if err != nil {
		// Fail closed to built-in ALTCHA on transient DB read error.
		return "altcha", "always", "medium"
	}
	val, found := vals["captcha_provider"]
	if !found {
		provider = "altcha"
	} else {
		provider = strings.ToLower(strings.TrimSpace(val))
	}
	mode = normalizeCaptchaMode(vals["captcha_mode"])
	difficulty = normalizeCaptchaDifficulty(vals["captcha_difficulty"])

	s.captchaCfgMu.Lock()
	s.captchaCfgCache = captchaCfgSnapshot{
		provider:   provider,
		mode:       mode,
		difficulty: difficulty,
		expiresAt:  now.Add(captchaCfgCacheTTL),
	}
	s.captchaCfgMu.Unlock()
	return provider, mode, difficulty
}

func (s *Server) acquireLoginSlot(ctx context.Context, ip string) (release func(), ok bool) {
	s.loginInflightMu.Lock()
	if s.loginInflightIP[ip] >= maxLoginInflightIP {
		s.loginInflightMu.Unlock()
		return nil, false
	}
	s.loginInflightIP[ip]++
	s.loginInflightMu.Unlock()

	releaseIP := func() {
		s.loginInflightMu.Lock()
		if n := s.loginInflightIP[ip] - 1; n <= 0 {
			delete(s.loginInflightIP, ip)
		} else {
			s.loginInflightIP[ip] = n
		}
		s.loginInflightMu.Unlock()
	}

	select {
	case s.loginAuthSem <- struct{}{}:
		return func() {
			<-s.loginAuthSem
			releaseIP()
		}, true
	case <-ctx.Done():
		releaseIP()
		return nil, false
	default:
		// Wait briefly for a global slot before rejecting bursts cleanly.
		timer := time.NewTimer(250 * time.Millisecond)
		defer timer.Stop()
		select {
		case s.loginAuthSem <- struct{}{}:
			return func() {
				<-s.loginAuthSem
				releaseIP()
			}, true
		case <-timer.C:
			releaseIP()
			return nil, false
		case <-ctx.Done():
			releaseIP()
			return nil, false
		}
	}
}

func (s *Server) loginFailureScore(ip, username string) int {
	n := s.throttle.Count("ip|" + ip)
	if u := strings.ToLower(strings.TrimSpace(username)); u != "" && len(u) <= maxLoginUsernameLen {
		if un := s.throttle.Count("user|" + u); un > n {
			n = un
		}
	}
	return n
}

func (s *Server) handleCaptchaChallenge(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	ipKey := "ch|" + ip
	if !s.challengeThrottle.Check(ipKey) {
		writeErr(w, http.StatusTooManyRequests, "too many captcha challenge requests; please try again shortly")
		return
	}
	s.challengeThrottle.Record(ipKey)

	provider, _, difficulty := s.effectiveCaptchaConfig(r.Context())
	if provider != "altcha" {
		writeErr(w, http.StatusNotFound, "built-in ALTCHA challenge is not enabled")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	uname := strings.TrimSpace(r.URL.Query().Get("username"))
	if len(uname) > maxLoginUsernameLen {
		uname = uname[:maxLoginUsernameLen]
	}
	failures := s.loginFailureScore(ip, uname)
	maxNum := altchaDifficultyMaxNumber(difficulty, failures)
	ch, err := s.altcha.CreateChallenge(r.Context(), maxNum)
	if err != nil {
		if s.deps.Log != nil {
			s.deps.Log.Error("altcha challenge creation failed", "error", err)
		}
		writeErr(w, http.StatusInternalServerError, "failed to create captcha challenge")
		return
	}
	writeJSON(w, http.StatusOK, ch)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		TOTP     string `json:"totp"`
		Captcha  string `json:"captcha"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if len(req.Username) > maxLoginUsernameLen || len(req.Password) > maxLoginPasswordLen ||
		len(req.TOTP) > maxLoginTOTPLen || len(req.Captcha) > altchaMaxPayloadBytes {
		writeErr(w, http.StatusBadRequest, "login field length exceeds allowed limit")
		return
	}
	ip := clientIP(r)
	normUser := strings.ToLower(strings.TrimSpace(req.Username))
	ipKey := "ip|" + ip
	userKey := "user|" + normUser

	// Hard 429 lockout is strictly IP-scoped so remote attackers cannot lock out a known account (e.g. admin)
	// across all IPs; per-username failures instead escalate adaptive PoW difficulty up to tier-3.
	if !s.throttle.Check(ipKey) {
		writeErr(w, http.StatusTooManyRequests, "too many failed attempts; please try again later")
		return
	}

	// Bound per-IP and global concurrent auth operations so adaptive-mode bursts cannot bypass failure counting
	// and flood Argon2id or external CAPTCHA endpoints simultaneously.
	releaseSlot, acquired := s.acquireLoginSlot(r.Context(), ip)
	if !acquired {
		writeErr(w, http.StatusTooManyRequests, "too many concurrent login attempts; please retry shortly")
		return
	}
	defer releaseSlot()

	// Re-check IP throttle after acquiring slot in case a previous in-flight request just tripped the limit.
	if !s.throttle.Check(ipKey) {
		writeErr(w, http.StatusTooManyRequests, "too many failed attempts; please try again later")
		return
	}

	// Verify CAPTCHA / ALTCHA PoW BEFORE Argon2id password hashing to prevent unauthenticated CPU exhaustion.
	provider, mode, difficulty := s.effectiveCaptchaConfig(r.Context())
	failures := s.loginFailureScore(ip, normUser)
	captchaRequired := provider != "" && (mode == "always" || failures >= altchaAdaptiveTrigger)
	if captchaRequired {
		switch provider {
		case "altcha":
			minMax := altchaDifficultyMaxNumber(difficulty, failures)
			status, err := s.altcha.VerifyDetailed(r.Context(), req.Captcha, minMax)
			if err != nil {
				if s.deps.Log != nil {
					s.deps.Log.Error("altcha verification error", "error", err)
				}
				writeErr(w, http.StatusServiceUnavailable, "captcha verification temporarily unavailable")
				return
			}
			switch status {
			case altchaOK:
				// verified
			case altchaDifficultyTooLow:
				// Valid PoW solved at a lower tier (e.g. username had prior failures before user typed it):
				// request a refreshed higher-tier challenge WITHOUT penalizing this client's IP throttle.
				writeJSON(w, http.StatusUnauthorized, map[string]any{
					"error":            "captcha difficulty escalated; please retry",
					"captcha_required": true,
					"retry_captcha":    true,
				})
				return
			case altchaCapacityFull:
				if s.deps.Log != nil {
					s.deps.Log.Warn("altcha replay protection table at capacity; failing closed", "ip", ip)
				}
				writeErr(w, http.StatusServiceUnavailable, "captcha verification temporarily busy; please retry")
				return
			default:
				s.throttle.Record(ipKey)
				s.deps.Audit.Write(r.Context(), audit.Event{
					Action: "auth.login", Target: normUser, IP: ip, Result: "failed",
					Extra: map[string]any{"reason": "captcha", "provider": "altcha"},
				})
				writeJSON(w, http.StatusUnauthorized, map[string]any{
					"error":            "captcha verification failed",
					"captcha_required": true,
				})
				return
			}
		case "turnstile", "recaptcha":
			rawSecret, foundSec, secErr := s.deps.Store.GetSetting(r.Context(), "captcha_secret")
			if secErr != nil || !foundSec || strings.TrimSpace(rawSecret) == "" {
				if s.deps.Log != nil {
					s.deps.Log.Error("external captcha enabled without configured secret; failing closed", "provider", provider, "error", secErr)
				}
				s.deps.Audit.Write(r.Context(), audit.Event{
					Action: "auth.login", Target: normUser, IP: ip, Result: "failed",
					Extra: map[string]any{"reason": "captcha_misconfigured", "provider": provider},
				})
				writeErr(w, http.StatusServiceUnavailable, "captcha provider is not properly configured")
				return
			}
			secret := rawSecret
			if s.deps.Cipher != nil {
				dec, decErr := s.deps.Cipher.DecryptSetting(rawSecret)
				if decErr != nil || strings.TrimSpace(dec) == "" {
					if s.deps.Log != nil {
						s.deps.Log.Error("failed to decrypt captcha_secret; failing closed", "provider", provider, "error", decErr)
					}
					writeErr(w, http.StatusServiceUnavailable, "captcha provider secret decryption failed")
					return
				}
				secret = dec
			}
			extErrKey := "extcap|" + ip
			if !s.extCaptchaErrThrottle.Check(extErrKey) {
				writeErr(w, http.StatusTooManyRequests, "too many captcha verification errors; please try again later")
				return
			}
			ok, err := verifyCaptcha(r.Context(), provider, secret, req.Captcha, ip)
			if err != nil {
				s.extCaptchaErrThrottle.Record(extErrKey)
				writeErr(w, http.StatusBadGateway, "captcha verification service unavailable")
				return
			}
			if !ok {
				s.throttle.Record(ipKey)
				s.deps.Audit.Write(r.Context(), audit.Event{
					Action: "auth.login", Target: normUser, IP: ip, Result: "failed",
					Extra: map[string]any{"reason": "captcha", "provider": provider},
				})
				writeJSON(w, http.StatusUnauthorized, map[string]any{
					"error":            "captcha verification failed",
					"captcha_required": true,
				})
				return
			}
		default:
			if s.deps.Log != nil {
				s.deps.Log.Error("unknown captcha_provider configured; failing closed", "provider", provider)
			}
			s.deps.Audit.Write(r.Context(), audit.Event{
				Action: "auth.login", Target: normUser, IP: ip, Result: "failed",
				Extra: map[string]any{"reason": "captcha_unknown_provider", "provider": provider},
			})
			writeErr(w, http.StatusServiceUnavailable, "unsupported captcha provider configuration")
			return
		}
	}

	u, err := s.deps.Store.GetUserByUsername(r.Context(), req.Username)
	if err != nil {
		if s.deps.Log != nil {
			s.deps.Log.Error("login user lookup failed", "error", err)
		}
		writeErr(w, http.StatusInternalServerError, "internal authentication error")
		return
	}
	ok := false
	if u != nil {
		ok, _ = auth.VerifyPassword(req.Password, u.PasswordHash)
	} else if dummyArgon2Hash != "" {
		_, _ = auth.VerifyPassword(req.Password, dummyArgon2Hash)
	}
	if u == nil || !ok || u.Status != "active" {
		s.throttle.Record(ipKey)
		if u != nil && normUser != "" {
			s.throttle.Record(userKey)
		}
		s.deps.Audit.Write(r.Context(), audit.Event{Action: "auth.login", Target: normUser, IP: ip, Result: "failed"})
		nowReq := provider != "" && (mode == "always" || s.loginFailureScore(ip, normUser) >= altchaAdaptiveTrigger)
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"error":            "invalid username or password",
			"captcha_required": nowReq,
		})
		return
	}

	// TOTP zorunluysa doğrula.
	if u.TOTPEnabled {
		if s.deps.Cipher == nil {
			writeErr(w, http.StatusInternalServerError, "encryption cipher unavailable")
			return
		}
		secret, err := s.deps.Cipher.Decrypt(u.TOTPSecretEnc.String)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "failed to decrypt TOTP secret")
			return
		}
		totpOK, err := auth.VerifyTOTP(string(secret), req.TOTP)
		if err != nil || !totpOK {
			s.throttle.Record(ipKey)
			if normUser != "" {
				s.throttle.Record(userKey)
			}
			s.deps.Audit.Write(r.Context(), audit.Event{Action: "auth.login", User: u.Username, Target: u.Username, IP: ip, Result: "failed",
				Extra: map[string]any{"reason": "totp"}})
			writeErr(w, http.StatusUnauthorized, "invalid TOTP code")
			return
		}
	}

	s.throttle.Reset(ipKey)
	if normUser != "" {
		s.throttle.Reset(userKey)
	}
	sessionID, csrf, err := s.deps.Sessions.Create(r.Context(), u.ID, ip, r.UserAgent())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: sessionID, Path: "/",
		HttpOnly: true, Secure: s.isHTTPSRequest(r), SameSite: http.SameSiteStrictMode,
		Expires: time.Now().Add(12 * time.Hour),
	})
	s.deps.Store.SetUserLastLogin(r.Context(), u.ID)
	s.deps.Audit.Write(r.Context(), audit.Event{
		User: u.Username, Action: "auth.login", Target: u.Username, IP: ip, Result: "success",
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"username":             u.Username,
		"must_change_password": u.MustChangePassword,
		"csrf_token":           csrf,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if sid, ok := r.Context().Value(ctxSessionID).(string); ok && sid != "" {
		s.deps.Sessions.Destroy(r.Context(), sid)
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: s.isHTTPSRequest(r), SameSite: http.SameSiteStrictMode,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	u, _ := userFromCtx(r.Context())
	role, _ := s.deps.Store.GetRoleName(r.Context(), u.RoleID)
	olsURL := ""
	if role == "admin" {
		olsURL, _, _ = s.deps.Store.GetSetting(r.Context(), "ols_url")
	}
	sftpPort := 2222
	if s.deps.SFTP != nil {
		sftpPort = s.deps.SFTP.ListenPort()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id": u.ID, "username": u.Username, "role": role,
		"must_change_password": u.MustChangePassword, "totp_enabled": u.TOTPEnabled,
		"ols_url": olsURL, "sftp_port": sftpPort,
	})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	u, ok := userFromCtx(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if len(req.NewPassword) < 12 || len(req.NewPassword) > 128 {
		writeErr(w, http.StatusBadRequest, "new password must be 12..128 characters")
		return
	}
	okOld, _ := auth.VerifyPassword(req.OldPassword, u.PasswordHash)
	if !okOld {
		writeErr(w, http.StatusUnauthorized, "current password is incorrect")
		return
	}
	hash, err := auth.HashPassword(req.NewPassword)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.deps.Store.UpdateUserPassword(r.Context(), u.ID, hash); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Revoke all other sessions for this user after password change.
	curSID, _ := r.Context().Value(ctxSessionID).(string)
	_ = s.deps.Store.DeleteUserSessionsExcept(r.Context(), u.ID, curSID)
	s.deps.Audit.Write(r.Context(), audit.Event{User: u.Username, IP: clientIP(r), Action: "auth.password_change", Target: u.Username, Result: "success"})

	// Sync OLS WebAdmin credentials ONLY when an administrator changes their password.
	role, _ := s.deps.Store.GetRoleName(r.Context(), u.RoleID)
	if role == "admin" && s.deps.Priv != nil {
		if _, err := s.deps.Priv.Call(r.Context(), "ols.webadmin_credentials", map[string]any{
			"username": u.Username,
			"password": req.NewPassword,
		}); err != nil {
			s.deps.Log.Warn("OLS WebAdmin senkronu başarısız", "error", err)
			s.deps.Audit.Write(r.Context(), audit.Event{Action: "ols.webadmin_sync",
				Target: u.Username, Result: "failed", Extra: map[string]any{"error": err.Error()}})
		} else {
			s.deps.Audit.Write(r.Context(), audit.Event{Action: "ols.webadmin_sync",
				Target: u.Username, Result: "success"})
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleChangeUsername(w http.ResponseWriter, r *http.Request) {
	u, ok := userFromCtx(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var req struct {
		Password    string `json:"password"`
		NewUsername string `json:"new_username"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if req.NewUsername == "" || len(req.NewUsername) > 32 {
		writeErr(w, http.StatusBadRequest, "invalid new username")
		return
	}
	okOld, _ := auth.VerifyPassword(req.Password, u.PasswordHash)
	if !okOld {
		writeErr(w, http.StatusUnauthorized, "current password is incorrect")
		return
	}
	if err := s.deps.Store.UpdateUserUsername(r.Context(), u.ID, req.NewUsername); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.deps.Audit.Write(r.Context(), audit.Event{
		User: u.Username, IP: clientIP(r), Action: "auth.username_change", Target: req.NewUsername, Result: "success",
	})

	// Sync OLS WebAdmin credentials ONLY when an administrator changes their username.
	role, _ := s.deps.Store.GetRoleName(r.Context(), u.RoleID)
	if role == "admin" && s.deps.Priv != nil {
		if _, err := s.deps.Priv.Call(r.Context(), "ols.webadmin_credentials", map[string]any{
			"username": req.NewUsername,
			"password": req.Password,
		}); err != nil {
			s.deps.Log.Warn("OLS WebAdmin senkronu başarısız", "error", err)
			s.deps.Audit.Write(r.Context(), audit.Event{Action: "ols.webadmin_sync",
				Target: req.NewUsername, Result: "failed", Extra: map[string]any{"error": err.Error()}})
		} else {
			s.deps.Audit.Write(r.Context(), audit.Event{Action: "ols.webadmin_sync",
				Target: req.NewUsername, Result: "success"})
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleMFAStart(w http.ResponseWriter, r *http.Request) {
	u, ok := userFromCtx(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "authentication required")
		return
	}
	secret, url, err := auth.GenerateTOTP("LLStack Panel", u.Username)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Sır henüz KAYDEDİLMEZ — enable aşamasında doğrulanınca kaydedilir.
	writeJSON(w, http.StatusOK, map[string]any{"secret": secret, "otpauth_url": url})
}

func (s *Server) handleMFAEnable(w http.ResponseWriter, r *http.Request) {
	u, ok := userFromCtx(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var req struct {
		Secret string `json:"secret"`
		Code   string `json:"code"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	totpOK, err := auth.VerifyTOTP(req.Secret, req.Code)
	if err != nil || !totpOK {
		writeErr(w, http.StatusBadRequest, "invalid TOTP code")
		return
	}
	enc, err := s.deps.Cipher.Encrypt([]byte(req.Secret))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.deps.Store.SetUserTOTPSecret(r.Context(), u.ID, enc); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.deps.Audit.Write(r.Context(), audit.Event{Action: "auth.mfa.enable", Target: u.Username, Result: "success"})
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleMFADisable(w http.ResponseWriter, r *http.Request) {
	u, ok := userFromCtx(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if req.Password == "" {
		writeErr(w, http.StatusBadRequest, "current password is required to disable MFA")
		return
	}
	pwOK, _ := auth.VerifyPassword(req.Password, u.PasswordHash)
	if !pwOK {
		s.deps.Audit.Write(r.Context(), audit.Event{User: u.Username, IP: clientIP(r), Action: "auth.mfa.disable", Target: u.Username, Result: "failed"})
		writeErr(w, http.StatusBadRequest, "invalid current password")
		return
	}
	if u.TOTPEnabled {
		secret, err := s.deps.Cipher.Decrypt(u.TOTPSecretEnc.String)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "TOTP secret decryption failed")
			return
		}
		totpOK, err := auth.VerifyTOTP(string(secret), req.Code)
		if err != nil || !totpOK {
			s.deps.Audit.Write(r.Context(), audit.Event{User: u.Username, IP: clientIP(r), Action: "auth.mfa.disable", Target: u.Username, Result: "failed"})
			writeErr(w, http.StatusBadRequest, "valid TOTP code is required to disable MFA")
			return
		}
	}
	if err := s.deps.Store.SetUserTOTPSecret(r.Context(), u.ID, ""); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.deps.Audit.Write(r.Context(), audit.Event{User: u.Username, IP: clientIP(r), Action: "auth.mfa.disable", Target: u.Username, Result: "success"})
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handlePATCreate(w http.ResponseWriter, r *http.Request) {
	u, ok := userFromCtx(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var req struct {
		Name        string `json:"name"`
		ExpiresDays int    `json:"expires_days"`
		Scopes      string `json:"scopes"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if req.Name == "" {
		req.Name = "token"
	}
	scopes := strings.TrimSpace(req.Scopes)
	if scopes == "" || scopes == "*" {
		scopes = "api:full"
	}
	validScopes := map[string]bool{"api:full": true, "mcp:read": true, "mcp:read,mcp:write": true}
	if !validScopes[scopes] {
		writeErr(w, http.StatusBadRequest, "invalid scopes (allowed: api:full, mcp:read, mcp:read,mcp:write)")
		return
	}
	expDays := req.ExpiresDays
	if expDays <= 0 {
		expDays = 90
	}
	if expDays > 365 {
		expDays = 365
	}
	expiresAt := time.Now().UTC().Add(time.Duration(expDays) * 24 * time.Hour).Format(time.RFC3339)

	token, err := auth.NewPAT()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "entropy unavailable")
		return
	}
	if _, err := s.deps.Store.InsertPATToken(r.Context(), store.PATToken{
		UserID:    u.ID,
		Name:      req.Name,
		TokenHash: auth.HashPAT(token),
		Scopes:    scopes,
		ExpiresAt: sql.NullString{String: expiresAt, Valid: true},
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.deps.Audit.Write(r.Context(), audit.Event{User: u.Username, IP: clientIP(r), Action: "auth.pat.create", Target: u.Username, Result: "success", Extra: map[string]any{"scopes": scopes}})
	// Ham token yalnızca BİR KEZ döner.
	writeJSON(w, http.StatusCreated, map[string]string{"token": token, "name": req.Name, "scopes": scopes, "expires_at": expiresAt})
}

func (s *Server) handlePATList(w http.ResponseWriter, r *http.Request) {
	u, ok := userFromCtx(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "authentication required")
		return
	}
	tokens, err := s.deps.Store.ListPATTokensByUser(r.Context(), u.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := []map[string]any{}
	for _, t := range tokens {
		out = append(out, map[string]any{
			"id": t.ID, "name": t.Name, "scopes": t.Scopes, "created_at": t.CreatedAt,
			"expires_at": t.ExpiresAt, "last_used_at": t.LastUsedAt,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handlePATDelete(w http.ResponseWriter, r *http.Request) {
	u, ok := userFromCtx(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "authentication required")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid id")
		return
	}
	tokens, _ := s.deps.Store.ListPATTokensByUser(r.Context(), u.ID)
	found := false
	for _, t := range tokens {
		if t.ID == id {
			found = true
			break
		}
	}
	if !found {
		writeErr(w, http.StatusNotFound, "token not found")
		return
	}
	if err := s.deps.Store.DeletePATToken(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// --- Siteler ---

func (s *Server) handleSitesList(w http.ResponseWriter, r *http.Request) {
	u, role, ok := s.requireAuth(w, r)
	if !ok {
		return
	}

	var userID int64
	if role != "admin" {
		userID = u.ID
	}

	sites, err := s.deps.Sites.ListSites(r.Context(), userID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sites)
}

func (s *Server) handleSiteCreate(w http.ResponseWriter, r *http.Request) {
	u, role, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	var req struct {
		Domain      string      `json:"domain"`
		Aliases     []string    `json:"aliases"`
		AppType     string      `json:"app_type"`
		PHPVersion  string      `json:"php_version"`
		NodeVersion string      `json:"node_version"`
		NodePort    int         `json:"node_port"`
		Limits      site.Limits `json:"limits"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	creq := site.CreateRequest{
		Domain:      req.Domain,
		Aliases:     req.Aliases,
		AppType:     req.AppType,
		PHPVersion:  req.PHPVersion,
		NodeVersion: req.NodeVersion,
		NodePort:    req.NodePort,
		Limits:      req.Limits,
	}

	if role != "admin" {
		creq.UserID = u.ID
		if err := s.enforcePlanForSiteCreate(r.Context(), u, &creq); err != nil {
			writeErr(w, http.StatusForbidden, err.Error())
			return
		}
	}
	id, err := s.deps.Sites.Create(r.Context(), creq)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.deps.Audit.Write(r.Context(), audit.Event{
		Action: "site.create", Target: id, User: u.Username, IP: clientIP(r), Extra: map[string]any{"msg": "Site oluşturuldu"},
	})
	writeJSON(w, http.StatusCreated, map[string]string{"id": id, "status": "creating"})
}

func (s *Server) handleSiteDelete(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if err := s.deps.Sites.Delete(r.Context(), r.PathValue("id")); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleSiteLimits(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireStrictAdmin(w, r); !ok {
		return
	}
	var req site.Limits
	if !decodeBody(w, r, &req) {
		return
	}
	if err := s.deps.Sites.UpdateLimits(r.Context(), r.PathValue("id"), req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleSiteFeatures(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var req map[string]bool
	if !decodeBody(w, r, &req) {
		return
	}
	if err := s.deps.Sites.SetFeatureFlags(r.Context(), r.PathValue("id"), req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// --- Dosyalar ---

func (s *Server) handleFilesList(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	entries, err := s.deps.Files.List(r.Context(), r.PathValue("id"), r.URL.Query().Get("path"))
	if err != nil {
		writeFileErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, entries)
}

func (s *Server) handleFileRead(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	content, hash, mtime, err := s.deps.Files.Read(r.Context(), r.PathValue("id"), r.URL.Query().Get("path"))
	if err != nil {
		writeFileErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"content_b64": base64.StdEncoding.EncodeToString(content),
		"sha256":      hash, "modified_at": mtime,
	})
}

func (s *Server) handleFileWrite(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var req struct {
		ContentB64    string `json:"content_b64"`
		ExpectedHash  string `json:"expected_hash"`
		ExpectedMTime string `json:"expected_mtime"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	content, err := base64.StdEncoding.DecodeString(req.ContentB64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid content_b64")
		return
	}
	err = s.deps.Files.Write(r.Context(), r.PathValue("id"), r.URL.Query().Get("path"),
		content, req.ExpectedHash, req.ExpectedMTime)
	if err != nil {
		writeFileErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleFileMkdir(w http.ResponseWriter, r *http.Request) {
	s.fileSimple(w, r, func(ctxID, path string) error {
		return s.deps.Files.Mkdir(r.Context(), ctxID, path)
	}, "path")
}

func (s *Server) handleFileRename(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var req struct {
		From string `json:"from"`
		To   string `json:"to"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if err := s.deps.Files.Rename(r.Context(), r.PathValue("id"), req.From, req.To); err != nil {
		writeFileErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleFileCopy(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var req struct {
		From string `json:"from"`
		To   string `json:"to"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if err := s.deps.Files.Copy(r.Context(), r.PathValue("id"), req.From, req.To); err != nil {
		writeFileErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleFileDelete(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var req struct {
		Path  string   `json:"path"`
		Paths []string `json:"paths"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	paths := req.Paths
	if req.Path != "" {
		paths = append(paths, req.Path)
	}
	siteID := r.PathValue("id")
	for _, p := range paths {
		// Trash kullanmadan DOĞRUDAN PrivBackend Remove kullan (Yetki hatasını çözmek için)
		if err := s.deps.Files.Remove(r.Context(), siteID, p); err != nil {
			writeFileErr(w, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleFileSymlink(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var req struct {
		Target string `json:"target"`
		Link   string `json:"link"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if err := s.deps.Files.Symlink(r.Context(), r.PathValue("id"), req.Target, req.Link); err != nil {
		writeFileErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) fileSimple(w http.ResponseWriter, r *http.Request, fn func(siteID, path string) error, field string) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var req struct {
		Path string `json:"path"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if err := fn(r.PathValue("id"), req.Path); err != nil {
		writeFileErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// writeFileErr, fm hatalarını HTTP kodlarına eşler (FILE_MANAGER §15).
func writeFileErr(w http.ResponseWriter, err error) {
	switch {
	case err == nil:
		return
	case err == fm.ErrOutsideRoot || err == fm.ErrInvalidPath:
		writeErr(w, http.StatusForbidden, err.Error())
	case err == fm.ErrConflict:
		writeErr(w, http.StatusConflict, err.Error())
	case err == fm.ErrRateLimited:
		writeErr(w, http.StatusTooManyRequests, err.Error())
	default:
		writeErr(w, http.StatusBadRequest, err.Error())
	}
}

// --- Upload ---

func (s *Server) handleUploadInit(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SiteID    string `json:"site_id"`
		Dir       string `json:"dir"`
		FileName  string `json:"file_name"`
		TotalSize int64  `json:"total_size"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if _, ok := s.canAccessSite(w, r, req.SiteID); !ok {
		return
	}
	id, err := s.deps.Uploads.Init(req.SiteID, req.Dir, req.FileName, req.TotalSize)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"upload_id": id})
}

func (s *Server) handleUploadChunk(w http.ResponseWriter, r *http.Request) {
	var req struct {
		UploadID string `json:"upload_id"`
		Index    int    `json:"index"`
		DataB64  string `json:"data_b64"`
		SHA256   string `json:"sha256"`
	}
	// Allow up to 68 MiB JSON body so base64-encoded chunks up to MaxChunkSize (50 MiB) succeed cleanly.
	if !decodeBodyLimit(w, r, &req, 68<<20) {
		return
	}
	siteID, okID := fm.UploadSiteID(req.UploadID)
	if !okID {
		writeErr(w, http.StatusBadRequest, "invalid upload_id")
		return
	}
	if _, ok := s.canAccessSite(w, r, siteID); !ok {
		return
	}
	data, err := base64.StdEncoding.DecodeString(req.DataB64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid data_b64")
		return
	}
	if maxChunk := s.deps.Uploads.MaxChunkSize(); maxChunk > 0 && int64(len(data)) > maxChunk {
		writeErr(w, http.StatusRequestEntityTooLarge, "chunk exceeds maximum allowed size")
		return
	}
	n, err := s.deps.Uploads.Chunk(req.UploadID, req.Index, data, req.SHA256)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]int64{"bytes": n})
}

func (s *Server) handleUploadFinalize(w http.ResponseWriter, r *http.Request) {
	var req struct {
		UploadID string `json:"upload_id"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	siteID, okID := fm.UploadSiteID(req.UploadID)
	if !okID {
		writeErr(w, http.StatusBadRequest, "invalid upload_id")
		return
	}
	if _, ok := s.canAccessSite(w, r, siteID); !ok {
		return
	}
	target, err := s.deps.Uploads.Finalize(r.Context(), req.UploadID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"target": target})
}

func (s *Server) handleUploadAbort(w http.ResponseWriter, r *http.Request) {
	var req struct {
		UploadID string `json:"upload_id"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	siteID, okID := fm.UploadSiteID(req.UploadID)
	if !okID {
		writeErr(w, http.StatusBadRequest, "invalid upload_id")
		return
	}
	if _, ok := s.canAccessSite(w, r, siteID); !ok {
		return
	}
	if err := s.deps.Uploads.Abort(req.UploadID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// --- Arşiv ---

func (s *Server) handleArchive(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var req struct {
		Action  string   `json:"action"`
		Format  string   `json:"format"`
		Target  string   `json:"target"`
		Sources []string `json:"sources"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	siteID := r.PathValue("id")
	var err error
	switch req.Action {
	case "create":
		err = s.deps.Archive.Create(r.Context(), siteID, req.Target, req.Format, req.Sources)
	case "extract":
		parts := strings.SplitN(req.Target, "|", 2) // "archive|dest"
		if len(parts) != 2 {
			writeErr(w, http.StatusBadRequest, "target must be in 'archive|destination' format")
			return
		}
		err = s.deps.Archive.Extract(r.Context(), siteID, parts[0], parts[1], req.Format)
	default:
		writeErr(w, http.StatusBadRequest, "unknown action")
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleTrashEmpty(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if s.deps.Trash == nil {
		writeErr(w, http.StatusNotImplemented, "trash service not enabled")
		return
	}
	if err := s.deps.Trash.Empty(r.Context(), r.PathValue("id")); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// --- PHP ---

func (s *Server) handlePHPVersions(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.requireAuth(w, r); !ok {
		return
	}
	vs, err := s.deps.PHP.ListVersions(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, vs)
}

func (s *Server) handlePHPSwitch(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var req struct {
		Version string `json:"version"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if err := s.deps.PHP.SwitchVersion(r.Context(), r.PathValue("id"), req.Version); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// --- Veritabanları ---

func (s *Server) handleDBList(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	dbs, err := s.deps.DB.ListDatabases(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, dbs)
}

func (s *Server) handleDBCreate(w http.ResponseWriter, r *http.Request) {
	u, role, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	siteID := r.PathValue("id")

	// Yetki kontrolü (admin değilse, sitenin sahibi olmalı ve plan DB limitini aşmamalı)
	if role != "admin" {
		st, err := s.deps.Store.GetSite(r.Context(), siteID)
		if err != nil || st == nil || st.UserID.Int64 != u.ID {
			writeErr(w, http.StatusForbidden, "access denied to this site")
			return
		}
		if err := s.enforcePlanForDBCreate(r.Context(), u); err != nil {
			writeErr(w, http.StatusForbidden, err.Error())
			return
		}
	}

	var req struct {
		Name   string `json:"name"`
		Engine string `json:"engine"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if err := s.deps.DB.CreateDatabaseOn(r.Context(), r.PathValue("id"), req.Name, req.Engine); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"status": "ok"})
}

func (s *Server) handleDBDrop(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if err := s.deps.DB.DropDatabase(r.Context(), r.PathValue("id"), r.PathValue("name")); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleDBUserList(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	users, err := s.deps.DB.ListUsers(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, users)
}

func (s *Server) handleDBUserCreate(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Engine   string `json:"engine"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	pw, err := s.deps.DB.CreateUserOn(r.Context(), r.PathValue("id"), req.Username, req.Password, req.Engine)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"password": pw})
}

func (s *Server) handleDBUserDrop(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if err := s.deps.DB.DropUser(r.Context(), r.PathValue("id"), r.PathValue("name")); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleDBUserPassword(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	pw, err := s.deps.DB.ResetPassword(r.Context(), r.PathValue("id"), r.PathValue("name"), req.Password)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"password": pw})
}

func (s *Server) handleDBGrant(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var req struct {
		Username string `json:"username"`
		Database string `json:"database"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if err := s.deps.DB.Grant(r.Context(), r.PathValue("id"), req.Username, req.Database); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleAdminerOpen(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var req struct {
		SiteID     string `json:"site_id"`
		DatabaseID int64  `json:"database_id"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	token, err := s.deps.DB.OpenAdminer(r.Context(), req.SiteID, req.DatabaseID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"token": token})
}

// --- SSL ---

func (s *Server) handleSSLInfo(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	info, err := s.deps.SSL.Info(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleSSLEnableLE(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if err := s.deps.SSL.EnableLetsEncrypt(r.Context(), r.PathValue("id")); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleSSLRenew(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if s.deps.SSL == nil {
		writeErr(w, http.StatusServiceUnavailable, "ssl service is not configured")
		return
	}
	if err := s.deps.SSL.RenewSite(r.Context(), r.PathValue("id")); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleSSLAccountRotate(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireStrictAdmin(w, r); !ok {
		return
	}
	if s.deps.SSL == nil {
		writeErr(w, http.StatusServiceUnavailable, "ssl service is not configured")
		return
	}
	if err := s.deps.SSL.RotateACMEAccountKey(r.Context()); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "rotated"})
}

func (s *Server) handleSSLCustom(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var req struct {
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if err := s.deps.SSL.InstallCustom(r.Context(), r.PathValue("id"), []byte(req.CertPEM), []byte(req.KeyPEM)); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleSSLDisable(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if err := s.deps.SSL.DisableSSL(r.Context(), r.PathValue("id")); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// --- Yedekler ---

func (s *Server) handleBackupRun(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var req struct {
		Kind    string `json:"kind"`
		Storage string `json:"storage"`
		Async   bool   `json:"async"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if req.Storage == "" {
		req.Storage = "local"
	}
	// Async: anlık yedekleme ekranı ilerlemeyi kayıt üzerinden izler.
	if req.Async {
		id, name, err := s.deps.Backups.RunAsync(r.Context(), r.PathValue("id"), req.Kind, req.Storage)
		if err != nil {
			writeErr(w, errStatus(err), err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": id, "name": name, "status": "running"})
		return
	}
	name, err := s.deps.Backups.RunWithStorage(r.Context(), r.PathValue("id"), req.Kind, req.Storage)
	if err != nil {
		writeErr(w, errStatus(err), err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"name": name})
}

// errStatus, çakışan (devam eden) yedek isteğini 409 olarak işaretler.
func errStatus(err error) int {
	if errors.Is(err, backup.ErrBackupRunning) {
		return http.StatusConflict
	}
	return http.StatusBadRequest
}
func (s *Server) handleBackupList(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	list, err := s.deps.Store.ListBackupsBySite(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, list)
}

// --- Drift ---

func (s *Server) handleDriftList(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	events, err := s.deps.Store.ListOpenDriftEvents(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, events)
}

func (s *Server) handleDriftScan(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	n, err := s.deps.DriftScan.Scan(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"found": n})
}

func (s *Server) handleDriftRepair(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var req struct {
		SiteID string `json:"site_id"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if err := s.deps.DriftFix.Repair(r.Context(), req.SiteID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleDriftAutoRepair(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if err := s.deps.DriftScan.SetAutoRepair(r.Context(), req.Enabled); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// --- Standalone Pure-Go SFTP ---

func (s *Server) handleSFTPList(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	list, err := s.deps.SFTP.ListAccounts(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []store.SFTPAccount{}
	}
	w.Header().Set("X-LLStack-SFTP-Port", strconv.Itoa(s.deps.SFTP.ListenPort()))
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleSFTPCreate(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var req struct {
		Username  string `json:"username"`
		Password  string `json:"password"`
		SSHPubKey string `json:"ssh_pubkey"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	siteID := r.PathValue("id")
	pwd, err := s.deps.SFTP.CreateAccountWithKey(r.Context(), siteID, req.Username, req.Password, req.SSHPubKey)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"password":       pwd,
		"login_username": siteID + "-" + strings.TrimSpace(req.Username),
		"port":           s.deps.SFTP.ListenPort(),
	})
}

func (s *Server) handleSFTPDelete(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if err := s.deps.SFTP.RemoveAccount(r.Context(), r.PathValue("id"), r.PathValue("username")); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// Settings Endpoints (strict global admin only; secrets are encrypted at rest and never echoed back)
func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireStrictAdmin(w, r); !ok {
		return
	}
	ctx := r.Context()
	get := func(k string) string { v, _, _ := s.deps.Store.GetSetting(ctx, k); return v }
	provider, mode, difficulty := s.effectiveCaptchaConfig(ctx)
	hasSecret := get("captcha_secret") != ""
	writeJSON(w, http.StatusOK, map[string]any{
		"captcha_provider":        provider,
		"captcha_mode":            mode,
		"captcha_difficulty":      difficulty,
		"captcha_sitekey":         get("captcha_sitekey"),
		"has_captcha_secret":      hasSecret,
		"backup_global_enabled":   get("backup_global_enabled"),
		"backup_global_time":      get("backup_global_time"),
		"backup_global_frequency": get("backup_global_frequency"),
		"backup_global_kind":      get("backup_global_kind"),
		"ols_url":                 get("ols_url"),
	})
}

func (s *Server) handleSaveSettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireStrictAdmin(w, r); !ok {
		return
	}
	var req map[string]string
	if !decodeBody(w, r, &req) {
		return
	}
	if rawProv, ok := req["captcha_provider"]; ok {
		p := strings.ToLower(strings.TrimSpace(rawProv))
		switch p {
		case "", "altcha", "turnstile", "recaptcha":
			req["captcha_provider"] = p
		default:
			writeErr(w, http.StatusBadRequest, "captcha_provider must be one of '', 'altcha', 'turnstile', 'recaptcha'")
			return
		}
	}
	if rawMode, ok := req["captcha_mode"]; ok {
		m := strings.ToLower(strings.TrimSpace(rawMode))
		if m != "" && m != "always" && m != "adaptive" {
			writeErr(w, http.StatusBadRequest, "captcha_mode must be 'always' or 'adaptive'")
			return
		}
		req["captcha_mode"] = normalizeCaptchaMode(m)
	}
	if rawDiff, ok := req["captcha_difficulty"]; ok {
		d := strings.ToLower(strings.TrimSpace(rawDiff))
		if d != "" && d != "low" && d != "medium" && d != "high" {
			writeErr(w, http.StatusBadRequest, "captcha_difficulty must be 'low', 'medium', or 'high'")
			return
		}
		req["captcha_difficulty"] = normalizeCaptchaDifficulty(d)
	}
	if rawURL, ok := req["ols_url"]; ok {
		trimmed := strings.TrimSpace(rawURL)
		if trimmed != "" {
			parsed, err := url.Parse(trimmed)
			if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
				writeErr(w, http.StatusBadRequest, "ols_url must be a valid http:// or https:// URL")
				return
			}
		}
		req["ols_url"] = trimmed
	}
	// Validate ALL fields and encrypt secrets BEFORE persisting anything so failed saves never partially commit.
	batch := make(map[string]string, len(req))
	allowed := []string{
		"captcha_provider", "captcha_mode", "captcha_difficulty", "captcha_sitekey",
		"backup_global_enabled", "backup_global_time",
		"backup_global_frequency", "backup_global_kind",
		"ols_url",
	}
	for _, k := range allowed {
		if v, ok := req[k]; ok {
			batch[k] = v
		}
	}

	clearSecret := strings.EqualFold(strings.TrimSpace(req["clear_captcha_secret"]), "true")
	rawSec := strings.TrimSpace(req["captcha_secret"])
	if clearSecret {
		batch["captcha_secret"] = ""
	} else if rawSec != "" {
		if s.deps.Cipher == nil {
			writeErr(w, http.StatusInternalServerError, "encryption cipher unavailable; refusing plaintext captcha_secret")
			return
		}
		enc, err := s.deps.Cipher.EncryptSetting(rawSec)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "failed to encrypt captcha_secret")
			return
		}
		batch["captcha_secret"] = enc
	}

	// Enforce that external providers (turnstile/recaptcha) always have a configured secret (fail-closed).
	finalProvider, _, _ := s.effectiveCaptchaConfig(r.Context())
	if nextProv, ok := batch["captcha_provider"]; ok {
		finalProvider = nextProv
	}
	if finalProvider == "turnstile" || finalProvider == "recaptcha" {
		hasNewSecret := rawSec != "" && !clearSecret
		hasExistingSecret := false
		if !clearSecret {
			if existing, ok, err := s.deps.Store.GetSetting(r.Context(), "captcha_secret"); err == nil && ok && strings.TrimSpace(existing) != "" {
				hasExistingSecret = true
			}
		}
		if !hasNewSecret && !hasExistingSecret {
			writeErr(w, http.StatusBadRequest, "captcha_secret is required for turnstile/recaptcha provider")
			return
		}
	}

	if err := s.deps.Store.SetSettingsBatch(r.Context(), batch); err != nil {
		if s.deps.Log != nil {
			s.deps.Log.Error("failed to save settings batch", "error", err)
		}
		writeErr(w, http.StatusInternalServerError, "failed to save settings")
		return
	}
	s.invalidateCaptchaConfigCache()
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handlePublicSettings(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	provider, mode, difficulty := s.effectiveCaptchaConfig(r.Context())
	siteKey, _, _ := s.deps.Store.GetSetting(r.Context(), "captcha_sitekey")
	failures := s.loginFailureScore(clientIP(r), "")
	captchaRequired := provider != "" && (mode == "always" || failures >= altchaAdaptiveTrigger)
	challengeURL := ""
	if provider == "altcha" {
		challengeURL = "/api/v1/auth/captcha/challenge"
	}
	sourceURL := s.deps.SourceURL
	if sourceURL == "" {
		sourceURL = "https://github.com/web-casa/LLStack/tree/v2"
	}
	ver := s.deps.Version
	if ver == "" {
		ver = "dev"
	}
	commit := s.deps.Commit
	if commit == "" {
		commit = "none"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"captcha_provider":      provider,
		"captcha_mode":          mode,
		"captcha_difficulty":    difficulty,
		"captcha_required":      captchaRequired,
		"captcha_sitekey":       siteKey,
		"captcha_challenge_url": challengeURL,
		"version":               ver,
		"commit":                commit,
		"license":               "AGPL-3.0-or-later",
		"source_url":            sourceURL,
	})
}

// GET /api/v1/sites/{id}/backup-schedule — returns per-site backup schedule.
func (s *Server) handleSiteBackupScheduleGet(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	siteID := r.PathValue("id")
	ctx := r.Context()
	get := func(k string) string { v, _, _ := s.deps.Store.GetSetting(ctx, k+siteID); return v }
	writeJSON(w, http.StatusOK, map[string]string{
		"enabled":   get("site_backup_enabled_"),
		"time":      get("site_backup_time_"),
		"frequency": get("site_backup_frequency_"),
		"kind":      get("site_backup_kind_"),
	})
}

// POST /api/v1/sites/{id}/backup-schedule — saves per-site backup schedule.
func (s *Server) handleSiteBackupScheduleSave(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	siteID := r.PathValue("id")
	ctx := r.Context()
	var req struct {
		Enabled   string `json:"enabled"`
		Time      string `json:"time"`
		Frequency string `json:"frequency"`
		Kind      string `json:"kind"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	set := func(suffix, val string) { s.deps.Store.SetSetting(ctx, suffix+siteID, val) }
	set("site_backup_enabled_", req.Enabled)
	set("site_backup_time_", req.Time)
	set("site_backup_frequency_", req.Frequency)
	set("site_backup_kind_", req.Kind)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}
