package api

import (
	"context"
	"database/sql"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/web-casa/llstack-panel/internal/store"
)

func TestM64AdvisorPlansLimitsEnforcementUserDisableAndAlertSSRF(t *testing.T) {
	ts, st, sitesRoot := testServer(t)
	ctx := context.Background()

	createAdmin(t, st, "admin", "AdminPass!123")
	tenantID := createRoleUser(t, st, "user", "planuser", "TenantPass!123", false)

	admin := newClient(t, ts.URL)
	admin.login("admin", "AdminPass!123")
	tenant := newClient(t, ts.URL)
	tenant.login("planuser", "TenantPass!123")

	// 1. Advisor returns 10 checks, max_score=100; tenant forbidden
	code, rep := admin.get("/api/v1/advisor")
	if code != http.StatusOK || rep["max_score"].(float64) != 100 {
		t.Fatalf("advisor expected 200 max_score=100, got %d: %v", code, rep)
	}
	if tc, _ := tenant.get("/api/v1/advisor"); tc != http.StatusForbidden {
		t.Fatalf("tenant advisor expected 403, got %d", tc)
	}

	// 2. Service Plan creation + assign to user + enforce max_sites=1 & strict admin on PUT /limits
	code, planResp := admin.post("/api/v1/plans", map[string]any{
		"name": "TinyPlan", "disk_mb": 1024, "memory_mb": 512,
		"cpu_quota_pct": 100, "pids_max": 64, "max_sites": 1, "max_dbs": 1,
		"allow_ssh_sftp": true, "allow_nodejs": false,
	}, true)
	if code != http.StatusCreated {
		t.Fatalf("create plan expected 201, got %d: %v", code, planResp)
	}
	planID := int64(planResp["id"].(float64))

	code, _ = admin.put("/api/v1/users/"+itoa64(tenantID), map[string]any{"plan_id": planID}, true)
	if code != http.StatusOK {
		t.Fatalf("assign plan to user expected 200, got %d", code)
	}

	// Pre-insert 1 existing site owned by tenant -> second POST /sites must be blocked (403)
	_ = st.InsertSite(ctx, store.Site{
		ID: "p1", Name: "p1.test", LinuxUser: "www-p1", HomeDir: filepath.Join(sitesRoot, "p1", "home"),
		Status: "active", AppType: "php", UserID: sql.NullInt64{Int64: tenantID, Valid: true},
	})
	code, _ = tenant.post("/api/v1/sites", map[string]any{"domain": "p2.test", "app_type": "php", "php_version": "8.5"}, true)
	if code != http.StatusForbidden {
		t.Fatalf("tenant exceeding plan max_sites expected 403, got %d", code)
	}

	// Non-admin tenant attempting to self-raise cgroup/disk limits MUST receive 403
	code, _ = tenant.put("/api/v1/sites/p1/limits", map[string]any{"disk_mb": 999999, "memory_max": 9999999999}, true)
	if code != http.StatusForbidden {
		t.Fatalf("tenant PUT /limits expected 403, got %d", code)
	}

	// 3. Disabling user MUST immediately revoke all active sessions (401 on subsequent request)
	code, _ = admin.put("/api/v1/users/"+itoa64(tenantID), map[string]any{"status": "disabled"}, true)
	if code != http.StatusOK {
		t.Fatalf("disable user expected 200, got %d", code)
	}
	if tc, _ := tenant.get("/api/v1/auth/me"); tc != http.StatusUnauthorized {
		t.Fatalf("disabled user session expected 401 immediately after revoke, got %d", tc)
	}

	// 4. Alert channel creation blocks SSRF loopback/metadata URLs, allows valid HTTPS webhook
	code, _ = admin.post("/api/v1/alerts/channels", map[string]any{
		"name": "EvilHook", "kind": "webhook",
		"config": map[string]string{"url": "https://169.254.169.254/latest/meta-data"},
	}, true)
	if code != http.StatusBadRequest {
		t.Fatalf("metadata SSRF alert webhook expected 400, got %d", code)
	}
	code, _ = admin.post("/api/v1/alerts/channels", map[string]any{
		"name": "OpsHook", "kind": "webhook",
		"config": map[string]string{"url": "https://hooks.example.com/llstack"},
	}, true)
	if code != http.StatusCreated {
		t.Fatalf("valid HTTPS alert webhook expected 201, got %d", code)
	}
}

func itoa64(v int64) string {
	return string(rune('0'+v)) // small test IDs 1..9
}
