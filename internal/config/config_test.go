package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// Dosya yoksa güvenli varsayılanlarla devam edilmeli.
func TestLoadMissingFileUsesDefaults(t *testing.T) {
	cfg, err := Load(filepath.Join(t.TempDir(), "yok.yaml"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Listen.Mode != "private" {
		t.Errorf("varsayılan mod private olmalı, %q geldi", cfg.Listen.Mode)
	}
	if cfg.Listen.Address == "" || cfg.Database.Path == "" {
		t.Error("varsayılan adres/db yolu boş olamaz")
	}
}

// YAML yalnızca yazılan alanları geçersiz kılmalı; diğerleri varsayılan kalmalı.
func TestLoadOverridesOnlyStatedFields(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "llstack.yaml")
	content := "listen:\n  address: \"0.0.0.0:8443\"\n  mode: public\ndatabase:\n  path: /tmp/a.db\n"
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Listen.Address != "0.0.0.0:8443" || cfg.Listen.Mode != "public" {
		t.Errorf("listen geçersiz kılınmadı: %+v", cfg.Listen)
	}
	if cfg.Database.Path != "/tmp/a.db" {
		t.Errorf("db path geçersiz kılınmadı: %q", cfg.Database.Path)
	}
	if cfg.Log.Format != "json" || cfg.Log.Level != "info" {
		t.Errorf("belirtilmeyen alanlar varsayılan kalmadı: %+v", cfg.Log)
	}
}

// Geçersiz mod/format değerleri reddedilmeli.
func TestValidateRejectsBadValues(t *testing.T) {
	cfg := Default()
	cfg.Listen.Mode = "herkese-acik"
	if err := cfg.Validate(); err == nil {
		t.Fatal("geçersiz listen.mode kabul edildi")
	}
	cfg = Default()
	cfg.Log.Format = "xml"
	if err := cfg.Validate(); err == nil {
		t.Fatal("geçersiz log.format kabul edildi")
	}
}

func makeSelfSignedCAPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "LLStack Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestValidateSSLConfigHardening(t *testing.T) {
	// Reject plaintext HTTP ACME directory URL
	cfg := Default()
	cfg.SSL.ACMEDirectoryURL = "http://127.0.0.1:14000/dir"
	if err := cfg.Validate(); err == nil {
		t.Fatal("plaintext http:// acme_directory_url must be rejected")
	}
	cfg.SSL.ACMEDirectoryURL = "https://127.0.0.1:14000/dir"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid https:// acme_directory_url rejected: %v", err)
	}

	// Reject traversal or relative ACME webroot
	cfg = Default()
	cfg.SSL.ACMEWebroot = "relative/acme"
	if err := cfg.Validate(); err == nil {
		t.Fatal("relative acme_webroot must be rejected")
	}
	cfg.SSL.ACMEWebroot = "/srv/llstack/../etc"
	if err := cfg.Validate(); err == nil {
		t.Fatal("traversal acme_webroot must be rejected")
	}

	// Test CA bundle ownership, mode, symlink, and PEM checks
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, makeSelfSignedCAPEM(t), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(caPath, 0o644); err != nil {
		t.Fatal(err)
	}

	// On Linux as non-root, strict root ownership check MUST fail closed by default.
	if runtime.GOOS == "linux" && os.Geteuid() != 0 {
		cfg = Default()
		cfg.SSL.ACMECABundle = caPath
		if err := cfg.Validate(); err == nil {
			t.Fatal("non-root owned acme_ca_bundle must be rejected fail-closed")
		}
	}

	// Allow non-root owner ONLY for remaining permission/symlink/PEM checks in this test.
	prev := allowNonRootCABundleForTest
	allowNonRootCABundleForTest = true
	defer func() { allowNonRootCABundleForTest = prev }()

	// Valid PEM + 0644 passes
	cfg = Default()
	cfg.SSL.ACMECABundle = caPath
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid CA bundle rejected: %v", err)
	}

	// Symlink CA bundle MUST be rejected
	linkPath := filepath.Join(dir, "ca-link.pem")
	if err := os.Symlink(caPath, linkPath); err != nil {
		t.Fatal(err)
	}
	cfg = Default()
	cfg.SSL.ACMECABundle = linkPath
	if err := cfg.Validate(); err == nil {
		t.Fatal("symlink acme_ca_bundle must be rejected")
	}

	// Group-writable CA bundle (0664) MUST be rejected on Linux
	if runtime.GOOS == "linux" {
		if err := os.Chmod(caPath, 0o664); err != nil {
			t.Fatal(err)
		}
		cfg = Default()
		cfg.SSL.ACMECABundle = caPath
		if err := cfg.Validate(); err == nil {
			t.Fatal("group-writable acme_ca_bundle must be rejected")
		}
		_ = os.Chmod(caPath, 0o644)
	}

	// Invalid PEM garbage MUST be rejected
	badPEM := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(badPEM, []byte("not a certificate"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg = Default()
	cfg.SSL.ACMECABundle = badPEM
	if err := cfg.Validate(); err == nil {
		t.Fatal("non-PEM acme_ca_bundle must be rejected")
	}
}
