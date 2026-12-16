package audit

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/web-casa/llstack-panel/internal/store"
)

func TestWriteAndList(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	if err := st.Migrate(); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	svc := New(st)
	ctx := context.Background()

	if err := svc.Write(ctx, Event{
		User:   "admin",
		IP:     "127.0.0.1",
		Action: "site.create",
		Target: "site001",
		Extra:  map[string]any{"domain": "example.com"},
	}); err != nil {
		t.Fatalf("Write: %v", err)
	}

	evs, err := svc.List(ctx, 1)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(evs) != 1 {
		t.Fatalf("1 kayıt bekleniyordu, %d geldi", len(evs))
	}
	e := evs[0]
	if e.Action != "site.create" || e.User != "admin" || e.IP != "127.0.0.1" || e.Target != "site001" {
		t.Errorf("alanlar eksik: %+v", e)
	}
	if e.RequestID == "" {
		t.Error("request_id otomatik üretilmeli")
	}
	if e.Result != "success" {
		t.Errorf("varsayılan result 'success' olmalı, %q geldi", e.Result)
	}
	if !strings.Contains(e.Extra, "example.com") {
		t.Errorf("extra JSON'a yazılmadı: %q", e.Extra)
	}
}

func TestAuditHashChainVerifyAndTamperDetection(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "audit-chain.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}
	svc := New(st)
	ctx := context.Background()

	for i, act := range []string{"auth.login", "site.create", "litehttpd.bot_challenge.update"} {
		if err := svc.Write(ctx, Event{User: "admin", IP: "127.0.0.1", Action: act, Target: "site001", Extra: map[string]any{"seq": i}}); err != nil {
			t.Fatal(err)
		}
	}

	rep, err := svc.VerifyChain(ctx)
	if err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	if !rep.Valid || rep.TotalEntries != 3 || rep.ChainedEntries != 3 || rep.HeadHash == "" || rep.HeadHash == "GENESIS" {
		t.Fatalf("expected valid 3-entry chain, got %+v", rep)
	}
	st.Close()

	// Simulate an offline attacker dropping the SQLite trigger and altering row #2.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.Exec(`DROP TRIGGER trg_audit_no_update`); err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.Exec(`UPDATE audit_logs SET action = 'tampered.action' WHERE id = 2`); err != nil {
		t.Fatal(err)
	}
	rawDB.Close()

	st2, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	rep2, err := New(st2).VerifyChain(ctx)
	if err != nil {
		t.Fatalf("VerifyChain after tamper: %v", err)
	}
	if rep2.Valid || rep2.BrokenAtID != 2 {
		t.Fatalf("expected tamper detected at id=2, got %+v", rep2)
	}
	st2.Close()

	// Simulate attacker wiping all hashes to '' to bypass legacy row skipping (P1-1 regression test).
	rawDB2, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB2.Exec(`UPDATE audit_logs SET prev_hash = '', entry_hash = ''`); err != nil {
		t.Fatal(err)
	}
	rawDB2.Close()

	st3, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st3.Close()
	rep3, err := New(st3).VerifyChain(ctx)
	if err != nil {
		t.Fatalf("VerifyChain after wipe: %v", err)
	}
	if rep3.Valid {
		t.Fatalf("expected hash-wipe attack to fail verification, got %+v", rep3)
	}
}
