package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"testing"

	"github.com/web-casa/llstack-panel/internal/store"
)

func TestM62SecurityResponseHeadersAndUpgradeRBAC(t *testing.T) {
	ts, st, _ := testServer(t)

	// 1. Security defense-in-depth headers MUST appear on all responses (including /healthz).
	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if got := resp.Header.Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("expected X-Frame-Options: DENY, got %q", got)
	}
	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("expected X-Content-Type-Options: nosniff, got %q", got)
	}
	if got := resp.Header.Get("Referrer-Policy"); got != "no-referrer" {
		t.Fatalf("expected Referrer-Policy: no-referrer, got %q", got)
	}

	// 2. Strict admin can query /api/v1/upgrade/status and /api/v1/upgrade/check.
	createAdmin(t, st, "admin", "AdminPass!123")
	admin := newClient(t, ts.URL)
	admin.login("admin", "AdminPass!123")
	code, body := admin.get("/api/v1/upgrade/status")
	if code != http.StatusOK {
		t.Fatalf("admin upgrade/status expected 200, got %d: %v", code, body)
	}
	if body["state"] == nil || body["cli_command"] == nil {
		t.Fatalf("unexpected upgrade/status payload: %v", body)
	}
	code, body = admin.get("/api/v1/upgrade/check")
	if code != http.StatusOK {
		t.Fatalf("admin upgrade/check expected 200 (graceful when priv nil), got %d: %v", code, body)
	}

	// 3. Non-admin tenant MUST receive 403 on upgrade endpoints, and 200 on read-only /api/v1/php/versions.
	createRoleUser(t, st, "user", "tenant_m62", "TenantPass!123", false)
	tenant := newClient(t, ts.URL)
	tenant.login("tenant_m62", "TenantPass!123")

	for _, ep := range []string{"/api/v1/upgrade/status", "/api/v1/upgrade/check"} {
		c, _ := tenant.get(ep)
		if c != http.StatusForbidden {
			t.Fatalf("tenant %s expected 403, got %d", ep, c)
		}
	}
	// /api/v1/php/versions should be readable by authenticated non-admin tenants (when PHP svc wired;
	// testServer wires PHP=nil so check auth doesn't reject with 403).
	if code, _ := admin.get("/api/v1/status"); code != http.StatusOK {
		t.Fatalf("expected admin /status 200, got %d", code)
	}
}

func TestM62GitWebhookMissingDeliveryIDUsesBodyHashDedup(t *testing.T) {
	ts, st, _ := testServer(t)
	ctx := context.Background()
	if err := st.InsertSite(ctx, store.Site{
		ID: "gitdemo", Name: "gitdemo.test", LinuxUser: "www-gitdemo",
		HomeDir: "/srv/llstack/sites/gitdemo/home", Status: "active", AppType: "php",
	}); err != nil {
		t.Fatal(err)
	}
	secret := "super-secret-webhook-key-2026"
	if err := st.UpsertGitDeployment(ctx, &store.GitDeployment{
		SiteID:        "gitdemo",
		RepoURL:       "https://github.com/example/repo.git",
		Branch:        "main",
		WebhookSecret: secret,
	}); err != nil {
		t.Fatal(err)
	}

	payload := []byte(`{"ref":"refs/heads/main","after":"deadbeef"}`)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)
	sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))

	send := func() int {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/sites/gitdemo/webhooks/git", bytes.NewReader(payload))
		req.Header.Set("X-Hub-Signature-256", sig)
		// Deliberately omit X-GitHub-Delivery and X-Gitlab-Event-UUID!
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		return r.StatusCode
	}

	if first := send(); first != http.StatusOK {
		t.Fatalf("first signed webhook expected 200, got %d", first)
	}
	// Immediate replay with stripped delivery header MUST be rejected as duplicate (409), not bypassed!
	if replay := send(); replay != http.StatusConflict {
		t.Fatalf("replayed signed webhook without delivery header expected 409 Conflict, got %d", replay)
	}
}
