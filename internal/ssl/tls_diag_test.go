package ssl

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func generateTestCertPair(t *testing.T, dnsName string) (tls.Certificate, []byte, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(60 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{dnsName},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("failed to append test cert to pool")
	}
	return pair, certPEM, pool
}

func startLocalTLSServer(t *testing.T, cfg *tls.Config) (string, func()) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(conn)
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		<-done
	}
}

func writeDiskFullchain(t *testing.T, certsRoot, domain string, certPEM []byte) {
	t.Helper()
	dir := filepath.Join(certsRoot, domain)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fullchain.pem"), certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDiagnoseDomain_PQCClassicAndVerifySeparation(t *testing.T) {
	const domain = "example.test"
	certsRoot := t.TempDir()
	pair, certPEM, rootPool := generateTestCertPair(t, domain)
	writeDiskFullchain(t, certsRoot, domain, certPEM)

	addr, stop := startLocalTLSServer(t, &tls.Config{
		Certificates: []tls.Certificate{pair},
		MinVersion:   tls.VersionTLS13,
	})
	defer stop()

	fakeLookup := func(ctx context.Context, host string) ([]string, error) {
		// Non-routable RFC 5737 IP; must never be dialed.
		return []string{"203.0.113.10"}, nil
	}

	// 1. Default system roots: self-signed cert MUST be observed & matched to disk,
	//    while ChainVerified MUST be false.
	rep, err := diagnoseDomainWithDialer(context.Background(), certsRoot, domain, addr, nil, fakeLookup, nil)
	if err != nil {
		t.Fatalf("diagnoseDomainWithDialer failed: %v", err)
	}
	if !rep.DiskCert.Exists {
		t.Fatalf("expected disk cert to exist: %+v", rep.DiskCert)
	}
	if rep.DiskCert.DaysRemaining < 58 || rep.DiskCert.DaysRemaining > 61 {
		t.Errorf("unexpected DaysRemaining: %d", rep.DiskCert.DaysRemaining)
	}
	if !rep.LocalHandshake.PQCEnabled || rep.LocalHandshake.PQCCurve != tls.X25519MLKEM768.String() {
		t.Errorf("expected PQC X25519MLKEM768 enabled, got: %+v", rep.LocalHandshake)
	}
	if !rep.LocalHandshake.ClassicFallbackOK || rep.LocalHandshake.ClassicCurve != tls.X25519.String() {
		t.Errorf("expected classic X25519 fallback ok, got: %+v", rep.LocalHandshake)
	}
	if rep.LocalHandshake.TLSVersion != "TLS 1.3" {
		t.Errorf("expected TLS 1.3, got %q", rep.LocalHandshake.TLSVersion)
	}
	if !rep.LocalHandshake.DiskMatchesLive {
		t.Errorf("expected DiskMatchesLive=true (disk=%s live=%s)", rep.DiskCert.SHA256, rep.LocalHandshake.ObservedSHA256)
	}
	if rep.LocalHandshake.ChainVerified {
		t.Errorf("expected ChainVerified=false for untrusted self-signed cert")
	}
	if rep.LocalHandshake.ChainVerifyError == "" {
		t.Errorf("expected non-empty ChainVerifyError for untrusted self-signed cert")
	}
	if !rep.PublicDNS.Resolved || len(rep.PublicDNS.IPs) != 1 || rep.PublicDNS.IPs[0] != "203.0.113.10" {
		t.Errorf("unexpected PublicDNS: %+v", rep.PublicDNS)
	}
	if !strings.Contains(strings.ToLower(rep.PublicDNS.Note), "cloudflare") {
		t.Errorf("expected CDN note in PublicDNS.Note, got %q", rep.PublicDNS.Note)
	}

	// 2. Trusted root pool: ChainVerified MUST become true.
	repTrusted, err := diagnoseDomainWithDialer(context.Background(), certsRoot, domain, addr, nil, fakeLookup, rootPool)
	if err != nil {
		t.Fatalf("diagnoseDomainWithDialer (trusted) failed: %v", err)
	}
	if !repTrusted.LocalHandshake.ChainVerified || repTrusted.LocalHandshake.ChainVerifyError != "" {
		t.Errorf("expected ChainVerified=true with custom root pool, got verified=%v err=%q",
			repTrusted.LocalHandshake.ChainVerified, repTrusted.LocalHandshake.ChainVerifyError)
	}
}

func TestDiagnoseDomain_ClassicOnlyAndDiskMismatch(t *testing.T) {
	const domain = "classic.example.test"
	certsRoot := t.TempDir()

	livePair, _, rootPool := generateTestCertPair(t, domain)
	_, otherDiskPEM, _ := generateTestCertPair(t, domain)
	writeDiskFullchain(t, certsRoot, domain, otherDiskPEM)

	addr, stop := startLocalTLSServer(t, &tls.Config{
		Certificates:     []tls.Certificate{livePair},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
	})
	defer stop()

	fakeLookup := func(ctx context.Context, host string) ([]string, error) {
		return []string{"198.51.100.42"}, nil
	}

	rep, err := diagnoseDomainWithDialer(context.Background(), certsRoot, domain, addr, nil, fakeLookup, rootPool)
	if err != nil {
		t.Fatalf("diagnoseDomainWithDialer failed: %v", err)
	}
	if rep.LocalHandshake.PQCEnabled {
		t.Errorf("expected PQCEnabled=false for X25519-only server, got: %+v", rep.LocalHandshake)
	}
	if !rep.LocalHandshake.ClassicFallbackOK || rep.LocalHandshake.ClassicCurve != tls.X25519.String() {
		t.Errorf("expected classic X25519 fallback ok, got: %+v", rep.LocalHandshake)
	}
	if rep.LocalHandshake.DiskMatchesLive {
		t.Errorf("expected DiskMatchesLive=false for mismatched disk vs live cert")
	}
	if !rep.LocalHandshake.ChainVerified {
		t.Errorf("expected live chain verified against rootPool, got err=%q", rep.LocalHandshake.ChainVerifyError)
	}
	foundMismatchWarn := false
	for _, w := range rep.Warnings {
		if strings.Contains(w, "fingerprint") {
			foundMismatchWarn = true
		}
	}
	if !foundMismatchWarn {
		t.Errorf("expected fingerprint mismatch warning, got: %v", rep.Warnings)
	}
}

func TestDiagnoseDomain_RejectsInvalidDomain(t *testing.T) {
	certsRoot := t.TempDir()
	svc := NewService(nil, nil, nil, nil, nil, "", certsRoot, 0)
	if _, err := svc.DiagnoseDomain(context.Background(), "../etc/passwd"); err == nil {
		t.Fatal("expected invalid domain error")
	}
}

func TestDiagnoseDomain_ClassicFallbackRejectsNonX25519Curve(t *testing.T) {
	const domain = "p256.example.test"
	certsRoot := t.TempDir()
	pair, certPEM, rootPool := generateTestCertPair(t, domain)
	writeDiskFullchain(t, certsRoot, domain, certPEM)

	// Server only supports P-256 (never negotiates X25519).
	addr, stop := startLocalTLSServer(t, &tls.Config{
		Certificates:     []tls.Certificate{pair},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.CurveP256},
	})
	defer stop()

	fakeLookup := func(ctx context.Context, host string) ([]string, error) {
		return []string{"198.51.100.77"}, nil
	}

	rep, err := diagnoseDomainWithDialer(context.Background(), certsRoot, domain, addr, nil, fakeLookup, rootPool)
	if err != nil {
		t.Fatalf("diagnoseDomainWithDialer failed: %v", err)
	}
	if rep.LocalHandshake.ClassicFallbackOK {
		t.Fatalf("expected ClassicFallbackOK=false when server does not negotiate X25519, got: %+v", rep.LocalHandshake)
	}
	if rep.LocalHandshake.ClassicError == "" {
		t.Fatalf("expected non-empty ClassicError when X25519 fallback is not negotiated, got: %+v", rep.LocalHandshake)
	}

	// Also verify the unexpected-curve branch directly by overriding client CurvePreferences
	// to include P-256 so the handshake completes with CurveP256 instead of X25519.
	p256Dial := func(ctx context.Context, network, daddr string, cfg *tls.Config) (*tls.Conn, error) {
		cp := cfg.Clone()
		if len(cp.CurvePreferences) == 1 && cp.CurvePreferences[0] == tls.X25519 {
			cp.CurvePreferences = []tls.CurveID{tls.CurveP256}
		}
		d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 2 * time.Second}, Config: cp}
		c, err := d.DialContext(ctx, network, daddr)
		if err != nil {
			return nil, err
		}
		return c.(*tls.Conn), nil
	}
	repCurve, err := diagnoseDomainWithDialer(context.Background(), certsRoot, domain, addr, p256Dial, fakeLookup, rootPool)
	if err != nil {
		t.Fatalf("diagnoseDomainWithDialer (p256Dial) failed: %v", err)
	}
	if repCurve.LocalHandshake.ClassicFallbackOK {
		t.Fatalf("expected ClassicFallbackOK=false when negotiated curve is %s (not X25519)", repCurve.LocalHandshake.ClassicCurve)
	}
	if repCurve.LocalHandshake.ClassicCurve != tls.CurveP256.String() {
		t.Fatalf("expected ClassicCurve=%s, got %q", tls.CurveP256.String(), repCurve.LocalHandshake.ClassicCurve)
	}
	if !strings.Contains(repCurve.LocalHandshake.ClassicError, "X25519") {
		t.Fatalf("expected ClassicError to mention X25519, got %q", repCurve.LocalHandshake.ClassicError)
	}
}
