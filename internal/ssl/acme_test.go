package ssl

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"
)

func TestLocalSolverExplicitWorldReadableUnderStrictUmask(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permissions")
	}
	old := syscall.Umask(0o027)
	defer syscall.Umask(old)

	dir := filepath.Join(t.TempDir(), "acme")
	solver, err := NewLocalSolver(dir)
	if err != nil {
		t.Fatalf("NewLocalSolver: %v", err)
	}
	di, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if di.Mode().Perm() != 0o755 {
		t.Fatalf("acme dir perm = %04o, want 0755", di.Mode().Perm())
	}

	if err := solver.Present(context.Background(), "example.test", "tok123", "tok123.thumb"); err != nil {
		t.Fatalf("Present: %v", err)
	}
	fi, err := os.Stat(filepath.Join(dir, "tok123"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o644 {
		t.Fatalf("challenge file perm = %04o, want 0644 (must override daemon UMask=0027)", fi.Mode().Perm())
	}
	if err := solver.Present(context.Background(), "example.test", "../escape", "x"); err == nil {
		t.Fatal("traversal token must be rejected")
	}
	if err := solver.CleanUp(context.Background(), "example.test", "tok123", "tok123.thumb"); err != nil {
		t.Fatalf("CleanUp: %v", err)
	}
}

func TestLetsEncryptClientCustomCABundleVerifiesPrivateHTTPS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"newNonce":"ok"}`))
	}))
	defer srv.Close()

	caPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: srv.Certificate().Raw,
	})
	caPath := filepath.Join(t.TempDir(), "pebble-ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0o644); err != nil {
		t.Fatal(err)
	}

	// Without CA bundle, default client MUST reject self-signed TLS server (no InsecureSkipVerify).
	plainCli := NewLetsEncryptClient("qa@example.test", nil)
	hcPlain, err := plainCli.resolveHTTPClient()
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := hcPlain.Get(srv.URL); err == nil {
		resp.Body.Close()
		t.Fatal("client without CA bundle unexpectedly trusted self-signed TLS server")
	}

	// With CA bundle configured, TLS handshake succeeds cleanly.
	caCli := NewLetsEncryptClient("qa@example.test", nil)
	caCli.CABundlePath = caPath
	hcCA, err := caCli.resolveHTTPClient()
	if err != nil {
		t.Fatalf("resolveHTTPClient with CA bundle: %v", err)
	}
	resp, err := hcCA.Get(srv.URL)
	if err != nil {
		t.Fatalf("GET with custom CA bundle failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
}

func TestServiceRenewSite(t *testing.T) {
	ctx := context.Background()
	svc, _, ac, _, _ := testService(t)

	// Renew before enabling SSL must fail cleanly.
	if err := svc.RenewSite(ctx, "site001"); err == nil {
		t.Fatal("RenewSite before enabling SSL must fail")
	}

	// Enable LE SSL then trigger on-demand RenewSite -> cert rotates cleanly.
	if err := svc.EnableLetsEncrypt(ctx, "site001"); err != nil {
		t.Fatalf("EnableLetsEncrypt: %v", err)
	}
	c2, k2 := selfSigned(t, "example.com", time.Now().Add(90*24*time.Hour))
	ac.renewCert, ac.renewKey = c2, k2
	if err := svc.RenewSite(ctx, "site001"); err != nil {
		t.Fatalf("RenewSite: %v", err)
	}
	gotCert, _, err := svc.certs.Load("example.com")
	if err != nil {
		t.Fatal(err)
	}
	if string(gotCert) != string(c2) {
		t.Fatal("RenewSite did not replace stored certificate with renewed cert")
	}

	// Custom cert must NOT be ACME-renewed.
	cCustom, kCustom := selfSigned(t, "example.com", time.Now().Add(365*24*time.Hour))
	if err := svc.InstallCustom(ctx, "site001", cCustom, kCustom); err != nil {
		t.Fatalf("InstallCustom: %v", err)
	}
	if err := svc.RenewSite(ctx, "site001"); err == nil {
		t.Fatal("RenewSite on custom certificate must fail")
	}
}
