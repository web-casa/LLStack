package upgrade

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestUpgradeEnvFileSecurityAndStateMachine(t *testing.T) {
	tmp := t.TempDir()

	// 1. Allowlisted env file with 0600 passes; non-allowlisted LD_PRELOAD is ignored.
	envPath := filepath.Join(tmp, "pending.env")
	if err := os.WriteFile(envPath, []byte("# comment\nLLSTACK_UPGRADE_RPM_DIR=\"/opt/rpms\"\nLD_PRELOAD=/tmp/evil.so\nLLSTACK_UPGRADE_ALLOW_UNSIGNED=1\nLLSTACK_UPGRADE_SIMULATE_DEGRADED=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	vals, err := LoadEnvFile(envPath, false)
	if err != nil {
		t.Fatalf("LoadEnvFile 0600: %v", err)
	}
	if vals["LLSTACK_UPGRADE_RPM_DIR"] != "/opt/rpms" || vals["LLSTACK_UPGRADE_ALLOW_UNSIGNED"] != "1" || vals["LLSTACK_UPGRADE_SIMULATE_DEGRADED"] != "1" {
		t.Fatalf("unexpected env vals: %v", vals)
	}
	if _, leaked := vals["LD_PRELOAD"]; leaked {
		t.Fatal("LD_PRELOAD must never be accepted")
	}

	// 2. Overly permissive (0644) env file must be rejected on Linux.
	widePath := filepath.Join(tmp, "wide.env")
	if err := os.WriteFile(widePath, []byte("LLSTACK_UPGRADE_RPM_DIR=/opt/rpms\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadEnvFile(widePath, false); err == nil {
		t.Fatal("expected 0644 env file to be rejected")
	}

	// 3. Symlink env file must be rejected (O_NOFOLLOW).
	linkPath := filepath.Join(tmp, "link.env")
	if err := os.Symlink(envPath, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadEnvFile(linkPath, false); err == nil {
		t.Fatal("expected symlink env file to be rejected")
	}

	// 4. State save/load round-trip & NeedsRecovery matrix.
	statePath := filepath.Join(tmp, "state.json")
	if err := SaveState(statePath, State{Phase: "preflight_failed", DBPath: "/var/lib/llstack/llstack.db"}); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadState(statePath, false)
	if err != nil || loaded.Phase != "preflight_failed" {
		t.Fatalf("LoadState: %+v err=%v", loaded, err)
	}
	if NeedsRecovery(State{Phase: "succeeded"}) || NeedsRecovery(State{Phase: "rolled_back"}) || NeedsRecovery(State{Phase: "preflight_failed"}) || NeedsRecovery(State{Phase: "snapshot", InstalledRPMs: false}) {
		t.Fatal("non-mutating / terminal phases must not trigger rollback recovery")
	}
	if !NeedsRecovery(State{Phase: "installing", InstalledRPMs: true}) || !NeedsRecovery(State{Phase: "verifying", InstalledRPMs: true}) {
		t.Fatal("mutated interrupted phases must require recovery")
	}

	// 5. Loopback-only health URL validation blocks SSRF.
	if err := validateLoopbackHealthURL("http://127.0.0.1:8080/api/v1/settings/public"); err != nil {
		t.Fatalf("valid loopback rejected: %v", err)
	}
	for _, bad := range []string{"http://169.254.169.254/latest", "http://example.com/", "file:///etc/passwd"} {
		if err := validateLoopbackHealthURL(bad); err == nil {
			t.Errorf("non-loopback health URL accepted: %s", bad)
		}
	}

	// 6. DiscoverRPMs rejects symlinks inside RPM dir.
	rpmDir := filepath.Join(tmp, "rpms")
	if err := os.Mkdir(rpmDir, 0o700); err != nil {
		t.Fatal(err)
	}
	realFile := filepath.Join(tmp, "outside.rpm")
	_ = os.WriteFile(realFile, []byte("fake"), 0o600)
	_ = os.Symlink(realFile, filepath.Join(rpmDir, "evil.rpm"))
	if _, err := DiscoverRPMs(rpmDir, false); err == nil {
		t.Fatal("expected symlink rpm inside rpm dir to be rejected")
	}

	// 7. Non-root Run(--recover) must fail before touching anything.
	if os.Geteuid() != 0 {
		var out, errBuf bytes.Buffer
		if code := Run([]string{"--recover", "--state-dir", tmp}, &out, &errBuf); code == 0 {
			t.Fatal("non-root upgrade --recover must fail")
		}
	}
}
