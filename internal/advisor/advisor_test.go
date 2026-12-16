package advisor

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/store"
)

func TestAdvisorEvaluateProducesDeterministicScorecard(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "adv.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}
	au := audit.New(st)
	svc := New(st, au)

	rep, err := svc.Evaluate(context.Background())
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	if rep.MaxScore != 100 {
		t.Fatalf("expected MaxScore 100, got %d", rep.MaxScore)
	}
	if len(rep.Checks) != 10 {
		t.Fatalf("expected 10 checks, got %d", len(rep.Checks))
	}
	if rep.Score < 0 || rep.Score > 100 {
		t.Fatalf("invalid score: %d", rep.Score)
	}
}
