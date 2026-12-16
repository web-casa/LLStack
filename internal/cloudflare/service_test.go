package cloudflare

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	"github.com/web-casa/llstack-panel/internal/crypto"
	"github.com/web-casa/llstack-panel/internal/store"
)

func TestTenantCannotUseGlobalCloudflareTokenAndZoneValidation(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}

	// Look up admin (role_id=1) vs non-admin (role_id=2) roles created by migrations.
	adminID, err := st.InsertUser(ctx, store.User{Username: "admin", PasswordHash: "x", RoleID: 1, Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	tenantID, err := st.InsertUser(ctx, store.User{Username: "tenant1", PasswordHash: "x", RoleID: 2, Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.InsertSite(ctx, store.Site{ID: "adminsite", Name: "admin.example.com", LinuxUser: "www-adminsite", Status: "active", UserID: sql.NullInt64{Int64: adminID, Valid: true}}); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertSite(ctx, store.Site{ID: "tenantsite", Name: "tenant.example.com", LinuxUser: "www-tenantsite", Status: "active", UserID: sql.NullInt64{Int64: tenantID, Valid: true}}); err != nil {
		t.Fatal(err)
	}

	key, _ := crypto.GenerateKey()
	cipher, _ := crypto.New(key)
	encGlobal, _ := cipher.EncryptSetting("global-admin-cf-token")
	if err := st.SaveCloudflareAccount(ctx, &store.CloudflareAccount{APIToken: encGlobal}); err != nil {
		t.Fatal(err)
	}

	svc := NewService(Dependencies{Store: st, Cipher: cipher})

	// Admin-owned site MAY fall back to global admin Cloudflare token.
	tok, err := svc.token(ctx, "adminsite")
	if err != nil || tok != "global-admin-cf-token" {
		t.Fatalf("admin site global token fallback failed: (%q, %v)", tok, err)
	}

	// Non-admin tenant site MUST NOT inherit global admin Cloudflare token!
	if _, err := svc.token(ctx, "tenantsite"); err == nil || !strings.Contains(err.Error(), "site-scoped cloudflare api token is required") {
		t.Fatalf("expected tenant global-token isolation error, got %v", err)
	}

	// Invalid zone_id format is rejected before hitting Cloudflare API.
	if err := st.SaveCloudflareSettings(ctx, &store.CloudflareSettings{SiteID: "adminsite", ZoneID: "../bad-zone"}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.zoneID(ctx, "adminsite"); err == nil {
		t.Fatal("expected invalid zone_id rejection")
	}
}
