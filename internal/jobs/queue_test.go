package jobs

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/web-casa/llstack-panel/internal/store"
)

func TestQueueLifecycleAndCrashRecovery(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "jobs.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	q := New(st)

	// Simulate an interrupted job left running across a crash.
	if err := st.CreateJob(ctx, store.Job{ID: "job_crashed", Kind: "backup.run", Target: "site001", Status: "running"}); err != nil {
		t.Fatal(err)
	}
	recovered, err := q.Recover(ctx)
	if err != nil || recovered != 1 {
		t.Fatalf("Recover = %d err=%v, want 1", recovered, err)
	}
	jCrashed, err := q.Get(ctx, "job_crashed")
	if err != nil || jCrashed == nil || jCrashed.Status != "interrupted" {
		t.Fatalf("expected interrupted job, got %+v", jCrashed)
	}

	// Successful job persists result.
	jOK, err := q.RunSync(ctx, "litehttpd.audit", "site001", map[string]any{"strict": true}, func(context.Context) (any, error) {
		return map[string]any{"passed": true}, nil
	})
	if err != nil || jOK == nil || jOK.Status != "succeeded" || jOK.Attempts != 1 {
		t.Fatalf("RunSync success mismatch: %+v err=%v", jOK, err)
	}

	// Failed job persists error.
	jFail, err := q.RunSync(ctx, "site.repair", "site001", nil, func(context.Context) (any, error) {
		return nil, errors.New("boom")
	})
	if err == nil || jFail == nil || jFail.Status != "failed" || jFail.Error != "boom" {
		t.Fatalf("RunSync failure mismatch: %+v err=%v", jFail, err)
	}

	list, err := q.List(ctx, 10)
	if err != nil || len(list) != 3 {
		t.Fatalf("List len = %d err=%v, want 3", len(list), err)
	}
}
