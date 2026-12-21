package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/web-casa/llstack-panel/internal/priv"
	"github.com/web-casa/llstack-panel/internal/store"
)

func TestCtlDBBackupCheckAndRestore(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "llstack.db")
	snapPath := filepath.Join(tmp, "snap.db")

	// 1. Seed a real migrated SQLite DB with a site setting.
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := st.SetSetting(ctx, "m1_probe", "original-value"); err != nil {
		t.Fatal(err)
	}
	st.Close()

	// 2. db-check succeeds.
	var out, errBuf bytes.Buffer
	if code := runCtl([]string{"db-check", "--db", dbPath}, &out, &errBuf); code != 0 {
		t.Fatalf("db-check failed (%d): %s", code, errBuf.String())
	}

	// 3. db-backup creates a verified 0600 snapshot with sha256.
	out.Reset()
	errBuf.Reset()
	if code := runCtl([]string{"db-backup", "--db", dbPath, "--out", snapPath}, &out, &errBuf); code != 0 {
		t.Fatalf("db-backup failed (%d): %s", code, errBuf.String())
	}
	var bkResp map[string]any
	if err := json.Unmarshal(out.Bytes(), &bkResp); err != nil {
		t.Fatalf("parse db-backup JSON: %v (%s)", err, out.String())
	}
	if bkResp["ok"] != true || bkResp["sha256"] == "" {
		t.Fatalf("unexpected db-backup output: %v", bkResp)
	}
	fi, err := os.Stat(snapPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("backup mode = %o, want 0600", fi.Mode().Perm())
	}

	// 4. Mutate live DB, then restore from snapPath (--force skips systemd check in unit test).
	st, err = store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting(ctx, "m1_probe", "mutated-value"); err != nil {
		t.Fatal(err)
	}
	st.Close()

	out.Reset()
	errBuf.Reset()
	if code := runCtl([]string{"db-restore", "--db", dbPath, "--in", snapPath, "--force"}, &out, &errBuf); code != 0 {
		t.Fatalf("db-restore failed (%d): %s", code, errBuf.String())
	}
	var rsResp map[string]any
	if err := json.Unmarshal(out.Bytes(), &rsResp); err != nil {
		t.Fatalf("parse db-restore JSON: %v", err)
	}
	if rsResp["pre_restore"] == "" {
		t.Errorf("expected pre_restore safety snapshot path")
	}

	// 5. Verify original value is restored and passes db-check.
	st, err = store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	val, ok, err := st.GetSetting(ctx, "m1_probe")
	st.Close()
	if err != nil || !ok || val != "original-value" {
		t.Fatalf("expected restored value 'original-value', got val=%q ok=%v err=%v", val, ok, err)
	}

	// 6. Corrupt backup file MUST be rejected before touching live DB.
	corrupt := filepath.Join(tmp, "corrupt.db")
	if err := os.WriteFile(corrupt, []byte("not-a-sqlite-file"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := runCtl([]string{"db-restore", "--db", dbPath, "--in", corrupt, "--force"}, &out, &errBuf); code == 0 {
		t.Fatal("db-restore accepted corrupt input file")
	}

	// 7. db-backup refusing to overwrite active source DB path.
	out.Reset()
	errBuf.Reset()
	if code := runCtl([]string{"db-backup", "--db", dbPath, "--out", dbPath}, &out, &errBuf); code == 0 {
		t.Fatal("db-backup allowed overwriting live source db path")
	}
}

func TestLsphpSockReadyValidatesSocketAndRejectsSymlink(t *testing.T) {
	tmp := t.TempDir()
	siteDir := filepath.Join(tmp, "site001")
	if err := os.MkdirAll(siteDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. Symlink at socket path must be rejected immediately.
	sockPath := filepath.Join(siteDir, "lsphp.sock")
	if err := os.Symlink("/etc/passwd", sockPath); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	if code := priv.RunLsphpSockReadyTestOnly([]string{
		"--site", "site001", "--group", "nogroup",
		"--run-dir", tmp, "--timeout", "300ms",
	}, &out, &errBuf); code == 0 || !strings.Contains(errBuf.String(), "symlink") {
		t.Fatalf("expected symlink rejection, got code=%d stderr=%q", code, errBuf.String())
	}
	_ = os.Remove(sockPath)

	// 2. Real Unix socket created asynchronously succeeds and gets chmod 0660 + dir 0750.
	go func() {
		time.Sleep(100 * time.Millisecond)
		ln, err := net.Listen("unix", sockPath)
		if err == nil {
			defer ln.Close()
			time.Sleep(600 * time.Millisecond)
		}
	}()

	out.Reset()
	errBuf.Reset()
	if code := priv.RunLsphpSockReadyTestOnly([]string{
		"--site", "site001", "--group", "nogroup",
		"--run-dir", tmp, "--timeout", "2s",
	}, &out, &errBuf); code != 0 {
		t.Fatalf("lsphp-sock-ready failed (%d): %s", code, errBuf.String())
	}

	fiDir, err := os.Lstat(siteDir)
	if err != nil {
		t.Fatal(err)
	}
	if fiDir.Mode().Perm() != 0o750 {
		t.Errorf("socket dir mode = %o, want 0750", fiDir.Mode().Perm())
	}
	fiSock, err := os.Lstat(sockPath)
	if err != nil {
		t.Fatal(err)
	}
	if fiSock.Mode().Perm() != 0o660 {
		t.Errorf("socket mode = %o, want 0660", fiSock.Mode().Perm())
	}

	// 3. Invalid site / group names rejected.
	out.Reset()
	errBuf.Reset()
	if code := priv.RunLsphpSockReadyTestOnly([]string{"--site", "../evil", "--group", "nobody", "--run-dir", tmp}, &out, &errBuf); code == 0 {
		t.Error("invalid site accepted")
	}
	out.Reset()
	errBuf.Reset()
	if code := priv.RunLsphpSockReadyTestOnly([]string{"--site", "site001", "--group", "bad group!", "--run-dir", tmp}, &out, &errBuf); code == 0 {
		t.Error("invalid group accepted")
	}
}

func TestSemverAtLeast(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"litehttpd-audit 2.12.2", true},
		{"v2.13.0", true},
		{"3.0.0", true},
		{"2.12.1", false},
		{"2.11.9", false},
		{"invalid", false},
	}
	for _, tc := range cases {
		if got := semverAtLeast(tc.in, 2, 12, 2); got != tc.want {
			t.Errorf("semverAtLeast(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestCtlAuditVerifyAndUpgradeStatePersistence(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "audit.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}
	if _, err := st.InsertAuditLog(context.Background(), store.AuditLog{
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		User:      "admin", IP: "127.0.0.1", Action: "site.create", Target: "m1test", Result: "success", RequestID: "r1", Extra: "{}",
	}); err != nil {
		t.Fatal(err)
	}
	st.Close()

	var out, errBuf bytes.Buffer
	if code := runCtl([]string{"audit-verify", "--db", dbPath}, &out, &errBuf); code != 0 {
		t.Fatalf("audit-verify failed (%d): %s %s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), `"valid": true`) {
		t.Fatalf("expected valid chain JSON, got: %s", out.String())
	}

	// Non-root callers must be rejected up front even for --recover (P1-2).
	if os.Geteuid() != 0 {
		out.Reset()
		errBuf.Reset()
		if code := runCtl([]string{"upgrade", "--recover", "--state-dir", tmp}, &out, &errBuf); code == 0 {
			t.Fatalf("expected non-root upgrade --recover to fail, got exit 0")
		}
	}
}

func TestDoctorLiteHTTPDChecks(t *testing.T) {
	tmp := t.TempDir()

	// 1. litehttpd_worker parses top-level directives, ignores comments and nested blocks.
	confPath := filepath.Join(tmp, "httpd_config.conf")
	confData := strings.Join([]string{
		"# workerUser ignored",
		"virtualhost example.com {",
		"    workerUser nested_evil",
		"    user nested_user",
		"    group nested_group",
		"    workerVault 99",
		"}",
		"workerUser lswrkr # inline comment",
		"user nobody",
		"group nogroup",
		"workerVault 1",
		"",
	}, "\n")
	if err := os.WriteFile(confPath, []byte(confData), 0o600); err != nil {
		t.Fatal(err)
	}
	wChk := checkDoctorLiteHTTPDWorker(confPath)
	if wChk.Status != "ok" || wChk.Critical {
		t.Fatalf("unexpected worker check: %+v", wChk)
	}
	for _, want := range []string{"workerUser=lswrkr", "user=nobody", "group=nogroup", "workerVault=1"} {
		if !strings.Contains(wChk.Detail, want) {
			t.Errorf("worker detail %q missing %q", wChk.Detail, want)
		}
	}
	if strings.Contains(wChk.Detail, "nested") {
		t.Errorf("worker check leaked nested block directive: %q", wChk.Detail)
	}

	// Non-lswrkr workerUser must return warn with recommendation.
	nobodyConf := filepath.Join(tmp, "nobody.conf")
	if err := os.WriteFile(nobodyConf, []byte("workerUser nobody\nuser nobody\ngroup nogroup\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	nbChk := checkDoctorLiteHTTPDWorker(nobodyConf)
	if nbChk.Status != "warn" || nbChk.Critical || !strings.Contains(nbChk.Detail, "lswrkr") {
		t.Fatalf("expected non-critical warn for workerUser=nobody, got: %+v", nbChk)
	}

	// Unset workerUser must also return warn with recommendation.
	unsetConf := filepath.Join(tmp, "unset.conf")
	if err := os.WriteFile(unsetConf, []byte("user nobody\ngroup nogroup\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	unsetChk := checkDoctorLiteHTTPDWorker(unsetConf)
	if unsetChk.Status != "warn" || unsetChk.Critical || !strings.Contains(unsetChk.Detail, "workerUser=unset") || !strings.Contains(unsetChk.Detail, "lswrkr") {
		t.Fatalf("expected non-critical warn for unset workerUser, got: %+v", unsetChk)
	}

	if missChk := checkDoctorLiteHTTPDWorker(filepath.Join(tmp, "missing.conf")); missChk.Status != "warn" || missChk.Critical {
		t.Fatalf("expected non-critical warn for missing conf, got: %+v", missChk)
	}

	// 2. Streaming PQC token scan finds marker even across the 64 KiB chunk boundary.
	binPath := filepath.Join(tmp, "openlitespeed")
	const boundary = 64 * 1024
	payload := make([]byte, boundary-5)
	payload = append(payload, []byte("X25519MLKEM768")...)
	payload = append(payload, bytes.Repeat([]byte("A"), 1024)...)
	if err := os.WriteFile(binPath, payload, 0o755); err != nil {
		t.Fatal(err)
	}
	pqcOK := checkDoctorLiteHTTPDPQC([]string{binPath})
	if pqcOK.Status != "ok" || pqcOK.Critical {
		t.Fatalf("expected ok for boundary-spanning PQC marker, got: %+v", pqcOK)
	}

	noPQCBin := filepath.Join(tmp, "lshttpd-classic")
	if err := os.WriteFile(noPQCBin, []byte("no-pqc-here"), 0o755); err != nil {
		t.Fatal(err)
	}
	pqcWarn := checkDoctorLiteHTTPDPQC([]string{noPQCBin})
	if pqcWarn.Status != "warn" || pqcWarn.Critical {
		t.Fatalf("expected non-critical warn when PQC marker absent, got: %+v", pqcWarn)
	}

	// 3. Admin coexistence decision logic.
	if c := evaluateAdminCoexistence(true, false, true); c.Status != "warn" || c.Critical {
		t.Fatalf("expected warn when active, got: %+v", c)
	}
	if c := evaluateAdminCoexistence(false, true, true); c.Status != "warn" || c.Critical {
		t.Fatalf("expected warn when enabled, got: %+v", c)
	}
	if c := evaluateAdminCoexistence(false, false, true); c.Status != "ok" || c.Critical {
		t.Fatalf("expected ok when inactive & disabled, got: %+v", c)
	}
	if c := evaluateAdminCoexistence(false, false, false); c.Status != "ok" || c.Critical {
		t.Fatalf("expected ok when absent, got: %+v", c)
	}
}
