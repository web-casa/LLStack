package security

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/web-casa/llstack-panel/internal/store"
)

type fakePriv struct {
	lastOp   string
	lastArgs map[string]any
	err      error
}

func (f *fakePriv) Call(_ context.Context, op string, args map[string]any) (map[string]any, error) {
	f.lastOp = op
	f.lastArgs = args
	if f.err != nil {
		return nil, f.err
	}
	return map[string]any{"ok": true}, nil
}

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(); err != nil {
		t.Fatalf("store.Migrate: %v", err)
	}
	if err := st.InsertSite(context.Background(), store.Site{
		ID:     "site001",
		Name:   "example.com",
		Status: "active",
	}); err != nil {
		t.Fatalf("InsertSite: %v", err)
	}
	return st
}

func TestSetWAFAppliesVhostAndRollsBackOnFailure(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	svc := NewService(st, &fakePriv{}, "/srv/llstack/sites")

	var synced []string
	var syncErr error
	svc.SetVhostSync(func(_ context.Context, siteID string) error {
		synced = append(synced, siteID)
		return syncErr
	})

	// 1. Enable WAF succeeds and triggers vhost sync.
	if err := svc.SetWAF(ctx, "site001", true); err != nil {
		t.Fatalf("SetWAF(true): %v", err)
	}
	if len(synced) != 1 || synced[0] != "site001" {
		t.Fatalf("expected vhost sync for site001, got %v", synced)
	}
	got, err := svc.GetWAF(ctx, "site001")
	if err != nil || !got {
		t.Fatalf("expected waf_enabled=true, got (%v, %v)", got, err)
	}

	// 2. Disable WAF fails during vhost apply -> SQLite must roll back to true!
	syncErr = errors.New("ols reload failed")
	if err := svc.SetWAF(ctx, "site001", false); err == nil {
		t.Fatal("expected error when vhostSync fails")
	}
	got, err = svc.GetWAF(ctx, "site001")
	if err != nil || !got {
		t.Fatalf("expected rollback to waf_enabled=true, got (%v, %v)", got, err)
	}

	// 3. Missing site returns store.ErrNotFound.
	if err := svc.SetWAF(ctx, "missing", true); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected store.ErrNotFound, got %v", err)
	}
}

func TestSetProfileInstallsIniRollsBackAndUsesLLStackHeader(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	fp := &fakePriv{}
	svc := NewService(st, fp, "/srv/llstack/sites")

	if err := svc.SetProfile(ctx, "site001", "bogus"); !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("expected ErrInvalidProfile, got %v", err)
	}

	if err := svc.SetProfile(ctx, "site001", ProfileHardened); err != nil {
		t.Fatalf("SetProfile(hardened): %v", err)
	}
	if fp.lastOp != "php.install_ini" {
		t.Fatalf("expected php.install_ini op, got %q", fp.lastOp)
	}
	content, _ := fp.lastArgs["content"].(string)
	if !strings.Contains(content, "LLStack security profile: hardened") || strings.Contains(strings.ToLower(content), "aurapanel") {
		t.Fatalf("unexpected ini header/branding: %s", content)
	}

	// Simulate priv failure -> SQLite must roll back from minimal to hardened!
	fp.err = errors.New("priv timeout")
	if err := svc.SetProfile(ctx, "site001", ProfileMinimal); err == nil {
		t.Fatal("expected error when priv fails")
	}
	prof, err := svc.GetProfile(ctx, "site001")
	if err != nil || prof != ProfileHardened {
		t.Fatalf("expected rollback to hardened, got (%q, %v)", prof, err)
	}

	// Verify profile descriptions contain no Turkish/legacy branding.
	for _, p := range Profiles {
		if strings.Contains(p.Description, "güvenlik") || strings.Contains(p.Description, "izolasyon") {
			t.Fatalf("profile %s still has Turkish description: %q", p.ID, p.Description)
		}
	}
}
