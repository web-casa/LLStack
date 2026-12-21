package optimizer

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/priv"
	"github.com/web-casa/llstack-panel/internal/store"
)

type fakePriv struct {
	files     map[string]string
	failApply bool
	onApply   func()
}

func (f *fakePriv) Call(ctx context.Context, op string, args map[string]any) (map[string]any, error) {
	if f.files == nil {
		f.files = map[string]string{}
	}
	svc, _ := args["service"].(string)
	path := defaultDisplayPath(svc)
	switch op {
	case "optimizer.read":
		c, ok := f.files[svc]
		return map[string]any{
			"service":     svc,
			"target_path": path,
			"exists":      ok,
			"content":     c,
		}, nil
	case "optimizer.apply":
		if f.onApply != nil {
			f.onApply()
		}
		if f.failApply && args["reload"] == true {
			return nil, errors.New("service reload failed")
		}
		c, _ := args["content"].(string)
		if strings.TrimSpace(c) == "" {
			delete(f.files, svc)
			return map[string]any{"service": svc, "target_path": path, "removed": true, "reloaded": false}, nil
		}
		f.files[svc] = c
		return map[string]any{"service": svc, "target_path": path, "removed": false, "reloaded": args["reload"] == true}, nil
	default:
		return nil, errors.New("unexpected op: " + op)
	}
}

func TestClassifyTiers(t *testing.T) {
	cases := []struct {
		mb   uint64
		want string
	}{
		{512, "micro"},
		{1024, "micro"},
		{2048, "small"},
		{4096, "medium"},
		{8192, "large"},
		{16384, "xlarge"},
		{32768, "xxlarge"},
	}
	for _, tc := range cases {
		if got := ClassifyTier(tc.mb); got != tc.want {
			t.Fatalf("ClassifyTier(%d) = %q, want %q", tc.mb, got, tc.want)
		}
	}
}

func TestOptimizerRecommendApplyRollbackAndAutoRevert(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "opt.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}

	fp := &fakePriv{files: map[string]string{
		"php": "memory_limit = 128M\n",
	}}
	svc := NewService(st, fp, audit.New(st))
	svc.probe = func(ctx context.Context) (int, uint64, uint64, error) {
		return 4, 8192, 6000, nil
	}

	ctx := context.Background()
	recs, prof, err := svc.Recommend(ctx, "auto", "", "")
	if err != nil {
		t.Fatalf("Recommend: %v", err)
	}
	if prof.RecommendedTier != "large" || len(recs) != 5 {
		t.Fatalf("unexpected profile=%+v len(recs)=%d", prof, len(recs))
	}
	if !recs[0].Changed || !strings.Contains(recs[0].Diff, "-memory_limit = 128M") || !strings.Contains(recs[0].Diff, "+memory_limit = 512M") {
		t.Fatalf("unexpected PHP diff: %s", recs[0].Diff)
	}

	// Apply large tier to php
	res, err := svc.Apply(ctx, ApplyRequest{Service: "php", Tier: "large", Reload: false, Actor: "admin"})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if res.Snapshot.ID <= 0 || res.Snapshot.Status != "applied" || !strings.Contains(fp.files["php"], "memory_limit = 512M") {
		t.Fatalf("unexpected apply result: %+v file=%q", res, fp.files["php"])
	}

	// Rollback restores original 128M config
	rb, err := svc.Rollback(ctx, res.Snapshot.ID, false, "admin")
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if rb.Snapshot.Status != "rolled_back" || fp.files["php"] != "memory_limit = 128M\n" {
		t.Fatalf("rollback failed to restore previous content: %q", fp.files["php"])
	}

	// Failure during reload triggers automatic revert to previous state
	fp.failApply = true
	if _, err := svc.Apply(ctx, ApplyRequest{Service: "php", Tier: "xlarge", Reload: true, Actor: "admin"}); err == nil {
		t.Fatal("expected reload failure")
	}
	if fp.files["php"] != "memory_limit = 128M\n" {
		t.Fatalf("expected auto-revert to 128M, got %q", fp.files["php"])
	}

	snaps, err := svc.ListSnapshots(ctx, 10)
	if err != nil || len(snaps) != 2 || snaps[0].Status != "reverted_on_error" {
		t.Fatalf("unexpected snapshots: %+v err=%v", snaps, err)
	}
}

func TestLiteHTTPDPresetIncludesZstd160Params(t *testing.T) {
	want := []string{
		"enableZstdCompress 1",
		"zstdCompressLevel 3",
		"zstdAutoUpdateStatic 1",
		"zstdStaticCompressLevel 3",
	}
	for _, tier := range ValidTiers {
		content, _ := renderPreset("litehttpd", tier, 4)
		for _, w := range want {
			if !strings.Contains(content, w) {
				t.Fatalf("litehttpd preset for tier %q missing %q:\n%s", tier, w, content)
			}
		}
	}
}

func TestAll30PresetsPassPrivAllowlist(t *testing.T) {
	for _, tier := range ValidTiers {
		for _, svc := range ValidServices {
			content, params := renderPreset(svc, tier, 4)
			if len(params) == 0 || strings.TrimSpace(content) == "" {
				t.Fatalf("empty preset for %s/%s", svc, tier)
			}
			if err := priv.ValidateOptimizerContent(svc, content); err != nil {
				t.Fatalf("preset %s/%s failed priv allowlist validation: %v\n%s", svc, tier, err, content)
			}
		}
	}
}

func TestOptimizerApplySnapshotFailureRevertsAndRollbackChecksStatusErr(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "opt-err.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	fp := &fakePriv{files: map[string]string{
		"php": "memory_limit = 128M\n",
	}}
	svc := NewService(st, fp, audit.New(st))
	svc.probe = func(ctx context.Context) (int, uint64, uint64, error) {
		return 4, 8192, 6000, nil
	}

	// First apply succeeds so we can test Rollback status-update error next.
	applied, err := svc.Apply(ctx, ApplyRequest{Service: "php", Tier: "large", Reload: false, Actor: "admin"})
	if err != nil {
		t.Fatalf("initial Apply: %v", err)
	}

	// Force UpdateOptimizerSnapshotStatus to fail by recreating a rejecting trigger via raw snapshot close?
	// Close DB only after testing InsertOptimizerSnapshot failure by using a fresh DB without migration for insert.
	stBad, err := store.Open(filepath.Join(t.TempDir(), "unmigrated.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer stBad.Close()
	fp2 := &fakePriv{files: map[string]string{
		"php": "memory_limit = 128M\n",
	}}
	svcBad := NewService(stBad, fp2, nil)
	svcBad.probe = svc.probe
	if _, err := svcBad.Apply(ctx, ApplyRequest{Service: "php", Tier: "large", Reload: false, Actor: "admin"}); err == nil {
		t.Fatal("expected error when InsertOptimizerSnapshot fails")
	}
	if fp2.files["php"] != "memory_limit = 128M\n" {
		t.Fatalf("expected auto-revert to 128M on snapshot insert failure, got %q", fp2.files["php"])
	}

	// Test Rollback returning an error when UpdateOptimizerSnapshotStatus fails.
	fp.onApply = func() { _ = st.Close() }
	if _, err := svc.Rollback(ctx, applied.Snapshot.ID, false, "admin"); err == nil || !strings.Contains(err.Error(), "status after rollback") {
		t.Fatalf("expected Rollback status update error, got %v", err)
	}
}
