package advisor

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/store"
)

type mockLiteHTTPDCaps struct {
	caps map[string]any
	err  error
}

func (m mockLiteHTTPDCaps) GetCapabilities(ctx context.Context) (map[string]any, error) {
	return m.caps, m.err
}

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

func TestAdvisorEvaluateWithLiteHTTPDProvider(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "adv-lh.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}
	svc := New(st, audit.New(st))

	// 1. Conflict + incomplete runtime -> both warn, pointing to /litehttpd.
	svc.SetLiteHTTPD(mockLiteHTTPDCaps{caps: map[string]any{
		"litehttpd_admin_active": true,
		"worker_user":            "nobody",
		"shm_cl9":                false,
		"pqc_mlkem768":           false,
	}})
	rep, err := svc.Evaluate(context.Background())
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	if len(rep.Checks) != 12 {
		t.Fatalf("expected 12 checks with LiteHTTPD provider, got %d", len(rep.Checks))
	}
	foundConflict, foundRuntime := false, false
	for _, ch := range rep.Checks {
		switch ch.ID {
		case "litehttpd_admin_conflict":
			foundConflict = true
			if ch.Status != "warn" || ch.ActionRoute != "/litehttpd" {
				t.Errorf("unexpected litehttpd_admin_conflict check: %+v", ch)
			}
		case "litehttpd_runtime":
			foundRuntime = true
			if ch.Status != "warn" || !strings.Contains(ch.Detail, "lswrkr") {
				t.Errorf("unexpected litehttpd_runtime check: %+v", ch)
			}
		}
	}
	if !foundConflict || !foundRuntime {
		t.Fatalf("missing LiteHTTPD checks (conflict=%v runtime=%v)", foundConflict, foundRuntime)
	}

	// 2. Clean coexistence + full OLS 1.9.6 runtime readiness -> both pass.
	svc.SetLiteHTTPD(mockLiteHTTPDCaps{caps: map[string]any{
		"litehttpd_admin": map[string]any{"active": false, "enabled": false},
		"runtime": map[string]any{
			"worker_user": "lswrkr",
			"shm_layout":  "CL9",
			"pqc_enabled": true,
		},
	}})
	rep, err = svc.Evaluate(context.Background())
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	for _, ch := range rep.Checks {
		if ch.ID == "litehttpd_admin_conflict" || ch.ID == "litehttpd_runtime" {
			if ch.Status != "pass" || ch.Earned != ch.Weight {
				t.Errorf("expected pass with full weight for %s, got %+v", ch.ID, ch)
			}
		}
	}

	// 2b. Exact priv litehttpd.capabilities JSON schema -> both pass and conflict string warns.
	svc.SetLiteHTTPD(mockLiteHTTPDCaps{caps: map[string]any{
		"litehttpd_admin_conflict": "active",
		"worker_identity":          map[string]any{"worker_user": "lswrkr", "worker_group": "nogroup", "worker_vault": false},
		"shm_features":             map[string]any{"cl9": true, "cl10": true},
		"pqc_symbol_present":       true,
	}})
	rep, err = svc.Evaluate(context.Background())
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	for _, ch := range rep.Checks {
		if ch.ID == "litehttpd_admin_conflict" && ch.Status != "warn" {
			t.Errorf("expected warn for litehttpd_admin_conflict=active, got %+v", ch)
		}
		if ch.ID == "litehttpd_runtime" && (ch.Status != "pass" || ch.Earned != ch.Weight) {
			t.Errorf("expected pass for priv schema runtime, got %+v", ch)
		}
	}

	// 3. Provider error skips extra checks gracefully.
	svc.SetLiteHTTPD(mockLiteHTTPDCaps{err: errors.New("priv offline")})
	rep, err = svc.Evaluate(context.Background())
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	if len(rep.Checks) != 10 || rep.MaxScore != 100 {
		t.Fatalf("expected fallback to 10 checks / MaxScore 100 on provider error, got %d / %d", len(rep.Checks), rep.MaxScore)
	}
}

func TestAdvisorAdminMFADoesNotFailOpenOnDBError(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "adv-mfa-err.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}

	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()
	if _, err := rawDB.Exec("PRAGMA foreign_keys = OFF; DROP TABLE roles;"); err != nil {
		t.Fatalf("drop roles table: %v", err)
	}

	svc := New(st, audit.New(st))
	rep, err := svc.Evaluate(context.Background())
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	found := false
	for _, ch := range rep.Checks {
		if ch.ID == "admin_mfa" {
			found = true
			if ch.Status != "warn" || ch.Earned != 0 {
				t.Fatalf("expected admin_mfa warn/0 on DB error (no fail-open), got: %+v", ch)
			}
		}
	}
	if !found {
		t.Fatal("missing admin_mfa check in report")
	}
}
