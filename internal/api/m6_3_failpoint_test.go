//go:build failpoint

package api

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/web-casa/llstack-panel/internal/failpoint"
	"github.com/web-casa/llstack-panel/internal/store"
)

func TestM63SiteCloneFailpointRollback(t *testing.T) {
	ts, st, sitesRoot := testServer(t)
	ctx := context.Background()
	createAdmin(t, st, "admin", "AdminPass!123")
	if err := st.InsertSite(ctx, store.Site{
		ID: "s1", Name: "s1.example.com", LinuxUser: "www-s1",
		HomeDir: filepath.Join(sitesRoot, "s1", "home"), Status: "active", AppType: "php",
	}); err != nil {
		t.Fatal(err)
	}
	_, _ = st.InsertDomain(ctx, store.Domain{SiteID: "s1", Domain: "s1.example.com", Kind: "main"})

	admin := newClient(t, ts.URL)
	admin.login("admin", "AdminPass!123")

	failpoint.Reset()
	t.Cleanup(failpoint.Reset)
	failpoint.EnableOnceError("site.clone.after_create", errors.New("simulated clone failure"))

	code, _ := admin.post("/api/v1/sites/s1/clone", map[string]any{"target_domain": "clone-fail.example.com"}, true)
	if code != http.StatusInternalServerError {
		t.Fatalf("clone with armed failpoint expected 500, got %d", code)
	}

	// Second attempt after once-failpoint fired succeeds cleanly
	code, _ = admin.post("/api/v1/sites/s1/clone", map[string]any{"target_domain": "clone-ok.example.com"}, true)
	if code != http.StatusCreated {
		t.Fatalf("clone after failpoint cleared expected 201, got %d", code)
	}
}
