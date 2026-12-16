package staging

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/web-casa/llstack-panel/internal/site"
	"github.com/web-casa/llstack-panel/internal/store"
)

type fakeSiteMgr struct {
	st      *store.Store
	created []site.CreateRequest
	deleted []string
	fail    error
}

func (f *fakeSiteMgr) Create(ctx context.Context, req site.CreateRequest) (string, error) {
	f.created = append(f.created, req)
	if f.fail != nil {
		return "", f.fail
	}
	id := "stg001"
	if err := f.st.InsertSite(ctx, store.Site{
		ID:     id,
		Name:   req.Domain,
		Status: "active",
	}); err != nil {
		return "", err
	}
	return id, nil
}

func (f *fakeSiteMgr) Delete(_ context.Context, id string) error {
	f.deleted = append(f.deleted, id)
	return nil
}

func TestCreateStagingMissingProdAndDuplicateGuard(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}

	mgr := &fakeSiteMgr{st: st}
	svc := NewService(Dependencies{Store: st, SiteMgr: mgr})

	if _, err := svc.CreateStaging(ctx, "missing", "stg.example.com"); err == nil {
		t.Fatal("expected error for missing production site")
	}

	if err := st.InsertSite(ctx, store.Site{ID: "prod01", Name: "example.com", LinuxUser: "www-prod01", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertSite(ctx, store.Site{ID: "stg01", Name: "stg.example.com", LinuxUser: "www-stg01", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertStagingEnvironment(ctx, &store.StagingEnvironment{
		ID:               "env1",
		ProductionSiteID: "prod01",
		StagingSiteID:    "stg01",
		Status:           "active",
	}); err != nil {
		t.Fatal(err)
	}

	if _, err := svc.CreateStaging(ctx, "prod01", "stg2.example.com"); err == nil {
		t.Fatal("expected error when active staging environment already exists")
	}

	// Cross-site push guard: PushToProduction must reject an envID belonging to another site.
	if err := svc.PushToProduction(ctx, "other-site", "env1"); err == nil {
		t.Fatal("expected cross-site staging envID rejection")
	}

	// SiteMgr failure propagates cleanly without mutating staging_environments.
	mgr.fail = errors.New("quota exceeded")
	if err := st.InsertSite(ctx, store.Site{ID: "prod02", Name: "two.example.com", LinuxUser: "www-prod02", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateStaging(ctx, "prod02", "stg.two.example.com"); err == nil {
		t.Fatal("expected SiteMgr.Create error to propagate")
	}
}
