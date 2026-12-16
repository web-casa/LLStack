package sftp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pkgsftp "github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/fm"
	"github.com/web-casa/llstack-panel/internal/site"
	"github.com/web-casa/llstack-panel/internal/store"
)

func setupSFTPTestEnv(t *testing.T) (*Service, *Server, *fm.FileService, string, string) {
	t.Helper()
	tmp := t.TempDir()
	sitesRoot := filepath.Join(tmp, "sites")
	siteHome := filepath.Join(sitesRoot, "site001", "home")
	if err := os.MkdirAll(siteHome, 0o755); err != nil {
		t.Fatal(err)
	}

	st, err := store.Open(filepath.Join(tmp, "sftp.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	limits, _ := json.Marshal(site.DefaultLimits())
	if err := st.InsertSite(ctx, store.Site{
		ID: "site001", Name: "sftp.example.test", LinuxUser: "www-site001",
		HomeDir: siteHome, Status: "active", FeatureFlags: `{}`, Limits: string(limits),
	}); err != nil {
		t.Fatal(err)
	}

	au := audit.New(st)
	fileSvc := fm.New(fm.NewLocalBackend(), au, sitesRoot)
	sftpSvc := NewService(st, au, sitesRoot)
	hostKey := filepath.Join(tmp, "sftp_host_ed25519_key")
	srv, err := NewServer("127.0.0.1:0", hostKey, sftpSvc, fileSvc, nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	addr, err := srv.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	// Verify auto-generated host key has strict 0600 permissions.
	fi, err := os.Lstat(hostKey)
	if err != nil {
		t.Fatalf("host key stat: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("host key mode = %04o, want 0600", fi.Mode().Perm())
	}

	return sftpSvc, srv, fileSvc, addr, siteHome
}

func TestStandaloneSFTPEndToEndAndSecurity(t *testing.T) {
	svc, _, _, addr, siteHome := setupSFTPTestEnv(t)
	ctx := context.Background()

	// Create virtual account (Argon2id hashed in DB, password returned once).
	pw, err := svc.CreateAccount(ctx, "site001", "deploy", "")
	if err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	if len(pw) != 24 {
		t.Fatalf("unexpected generated password len=%d", len(pw))
	}
	loginUser := LoginUsername("site001", "deploy")

	// Wrong password must be rejected.
	badCfg := &ssh.ClientConfig{
		User:            loginUser,
		Auth:            []ssh.AuthMethod{ssh.Password("wrong-password-123456")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
	if _, err := ssh.Dial("tcp", addr, badCfg); err == nil {
		t.Fatal("expected bad password to be rejected")
	}

	// Valid Argon2id password connects cleanly.
	clientCfg := &ssh.ClientConfig{
		User:            loginUser,
		Auth:            []ssh.AuthMethod{ssh.Password(pw)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
	sshConn, err := ssh.Dial("tcp", addr, clientCfg)
	if err != nil {
		t.Fatalf("ssh.Dial valid password: %v", err)
	}
	defer sshConn.Close()

	// Shell/exec requests MUST be rejected unconditionally.
	if sess, err := sshConn.NewSession(); err == nil {
		if out, execErr := sess.CombinedOutput("id"); execErr == nil {
			t.Fatalf("exec request MUST be rejected, got output=%q", string(out))
		}
		_ = sess.Close()
	}

	// SFTP subsystem works end-to-end (mkdir, upload, download, list, rename, remove).
	sc, err := pkgsftp.NewClient(sshConn)
	if err != nil {
		t.Fatalf("sftp.NewClient: %v", err)
	}
	defer sc.Close()

	if err := sc.Mkdir("/app"); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	wf, err := sc.Create("/app/hello.txt")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := wf.Write([]byte("hello standalone pure-go sftp!")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := wf.Close(); err != nil {
		t.Fatalf("Close upload: %v", err)
	}

	// Verify file landed strictly inside siteHome/app/hello.txt.
	raw, err := os.ReadFile(filepath.Join(siteHome, "app", "hello.txt"))
	if err != nil || string(raw) != "hello standalone pure-go sftp!" {
		t.Fatalf("unexpected file on disk: %q err=%v", string(raw), err)
	}

	// Download via SFTP and verify content.
	rf, err := sc.Open("/app/hello.txt")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	got, err := io.ReadAll(rf)
	_ = rf.Close()
	if err != nil || string(got) != "hello standalone pure-go sftp!" {
		t.Fatalf("download mismatch: %q err=%v", string(got), err)
	}

	// List directory.
	list, err := sc.ReadDir("/app")
	if err != nil || len(list) != 1 || list[0].Name() != "hello.txt" {
		t.Fatalf("ReadDir /app unexpected: %+v err=%v", list, err)
	}

	// Symlink creation MUST be rejected.
	if err := sc.Symlink("/etc/passwd", "/app/evil-link"); err == nil {
		t.Fatal("expected SFTP symlink creation to be rejected")
	}

	// Path traversal ../../etc/passwd is clamped inside siteHome and cannot read host /etc/passwd.
	if fEsc, err := sc.Open("../../../../etc/passwd"); err == nil {
		_ = fEsc.Close()
		t.Fatal("expected traversal path not to open host /etc/passwd")
	}

	// Rename & Remove work cleanly.
	if err := sc.Rename("/app/hello.txt", "/app/renamed.txt"); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	if err := sc.Remove("/app/renamed.txt"); err != nil {
		t.Fatalf("Remove: %v", err)
	}

	// Public-key authentication works when configured.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	authKeyLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	if _, err := svc.CreateAccountWithKey(ctx, "site001", "ciuser", "", authKeyLine); err != nil {
		t.Fatalf("CreateAccountWithKey: %v", err)
	}
	pkCfg := &ssh.ClientConfig{
		User:            LoginUsername("site001", "ciuser"),
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
	pkConn, err := ssh.Dial("tcp", addr, pkCfg)
	if err != nil {
		t.Fatalf("ssh.Dial publickey: %v", err)
	}
	_ = pkConn.Close()
}

// TestSFTPCodexSemantics covers Codex review findings:
// - TransferError discards partial uploads without overwriting live files.
// - RMDIR rejects non-empty dirs and REMOVE rejects directories.
// - Non-truncating O_CREATE open preserves existing bytes.
// - Out-of-order ReadAt works throughout the file.
func TestSFTPCodexSemantics(t *testing.T) {
	svc, srv, fileSvc, addr, siteHome := setupSFTPTestEnv(t)
	ctx := context.Background()

	pw, err := svc.CreateAccount(ctx, "site001", "ops", "")
	if err != nil {
		t.Fatal(err)
	}
	sshConn, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User:            LoginUsername("site001", "ops"),
		Auth:            []ssh.AuthMethod{ssh.Password(pw)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sshConn.Close()

	sc, err := pkgsftp.NewClient(sshConn)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()

	// 1. Non-empty RMDIR & directory REMOVE must fail (non-recursive).
	if err := sc.Mkdir("/nonempty"); err != nil {
		t.Fatal(err)
	}
	f, err := sc.Create("/nonempty/keep.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write([]byte("ORIGINAL-CONTENT-1234567890"))
	_ = f.Close()

	if err := sc.RemoveDirectory("/nonempty"); err == nil {
		t.Fatal("expected RMDIR on non-empty directory to fail")
	}
	if err := sc.Remove("/nonempty"); err == nil {
		t.Fatal("expected REMOVE on directory to fail")
	}
	if _, err := os.Stat(filepath.Join(siteHome, "nonempty", "keep.txt")); err != nil {
		t.Fatalf("non-empty dir content was erroneously deleted: %v", err)
	}

	// 2. Non-truncating open (O_WRONLY|O_CREATE without O_TRUNC) preserves existing bytes.
	nf, err := sc.OpenFile("/nonempty/keep.txt", os.O_WRONLY|os.O_CREATE)
	if err != nil {
		t.Fatalf("OpenFile non-truncating: %v", err)
	}
	if _, err := nf.WriteAt([]byte("MODIFIED"), 0); err != nil {
		t.Fatalf("WriteAt: %v", err)
	}
	_ = nf.Close()
	gotAfterEdit, _ := os.ReadFile(filepath.Join(siteHome, "nonempty", "keep.txt"))
	if string(gotAfterEdit) != "MODIFIED-CONTENT-1234567890" {
		t.Fatalf("non-truncating open lost tail bytes: got %q", string(gotAfterEdit))
	}

	// 3. Out-of-order ReadAt works after consuming initial bytes.
	rf, err := sc.Open("/nonempty/keep.txt")
	if err != nil {
		t.Fatal(err)
	}
	buf1 := make([]byte, 8)
	if _, err := rf.ReadAt(buf1, 0); err != nil {
		t.Fatalf("ReadAt(0): %v", err)
	}
	buf2 := make([]byte, 10)
	if _, err := rf.ReadAt(buf2, 17); err != nil && err != io.EOF {
		t.Fatalf("ReadAt(17): %v", err)
	}
	buf3 := make([]byte, 7)
	if _, err := rf.ReadAt(buf3, 9); err != nil {
		t.Fatalf("backward ReadAt(9): %v", err)
	}
	_ = rf.Close()
	if string(buf1) != "MODIFIED" || string(buf2) != "1234567890" || string(buf3) != "CONTENT" {
		t.Fatalf("out-of-order ReadAt mismatch: %q %q %q", buf1, buf2, buf3)
	}

	// 4. TransferError aborts write handle without overwriting live file.
	fs := &siteSFTPFS{siteID: "site001", files: fileSvc, srv: srv}
	tmp, err := os.CreateTemp("", "sftp-abort-test-*")
	if err != nil {
		t.Fatal(err)
	}
	wh := &sftpWriteHandle{fs: fs, rel: "nonempty/keep.txt", tmp: tmp}
	_, _ = wh.WriteAt([]byte("PARTIAL-CORRUPT"), 0)
	wh.TransferError(io.ErrUnexpectedEOF)
	if err := wh.Close(); err != nil {
		t.Fatalf("aborted Close: %v", err)
	}
	afterAbort, _ := os.ReadFile(filepath.Join(siteHome, "nonempty", "keep.txt"))
	if string(afterAbort) != "MODIFIED-CONTENT-1234567890" {
		t.Fatalf("aborted SFTP transfer overwrote live file: %q", string(afterAbort))
	}
}
