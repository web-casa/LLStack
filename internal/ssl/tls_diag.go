package ssl

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/web-casa/llstack-panel/internal/ols"
)

const (
	defaultLocalTLSAddr = "127.0.0.1:443"
	tlsDiagTotalBudget  = 8 * time.Second
	tlsDiagStepTimeout  = 3 * time.Second
)

// TLSDiagReport summarizes a 3-way TLS diagnostic: disk certificate,
// local loopback TLS 1.3 handshake (PQC X25519MLKEM768 + classic X25519),
// and pure public DNS resolution.
type TLSDiagReport struct {
	Domain         string            `json:"domain"`
	CheckedAt      string            `json:"checked_at"`
	DiskCert       TLSDiskCertInfo   `json:"disk_cert"`
	LocalHandshake TLSLocalProbeInfo `json:"local_handshake"`
	PublicDNS      TLSDNSInfo        `json:"public_dns"`
	Summary        string            `json:"summary"`
	Warnings       []string          `json:"warnings,omitempty"`
}

// TLSDiskCertInfo describes the certificate currently stored at
// <certsRoot>/<domain>/fullchain.pem.
type TLSDiskCertInfo struct {
	Exists        bool     `json:"exists"`
	Subject       string   `json:"subject,omitempty"`
	Issuer        string   `json:"issuer,omitempty"`
	SANs          []string `json:"sans,omitempty"`
	NotBefore     string   `json:"not_before,omitempty"`
	NotAfter      string   `json:"not_after,omitempty"`
	DaysRemaining int      `json:"days_remaining"`
	SHA256        string   `json:"sha256,omitempty"`
	Error         string   `json:"error,omitempty"`
}

// TLSLocalProbeInfo captures separate observations from loopback TLS 1.3 handshakes
// (PQC X25519MLKEM768 and classic X25519 fallback), cleanly separated from certificate
// trust-chain verification.
type TLSLocalProbeInfo struct {
	TargetAddr        string   `json:"target_addr"`
	PQCEnabled        bool     `json:"pqc_enabled"`
	PQCCurve          string   `json:"pqc_curve,omitempty"`
	PQCError          string   `json:"pqc_error,omitempty"`
	ClassicFallbackOK bool     `json:"classic_fallback_ok"`
	ClassicCurve      string   `json:"classic_curve,omitempty"`
	ClassicError      string   `json:"classic_error,omitempty"`
	TLSVersion        string   `json:"tls_version,omitempty"`
	ObservedSubject   string   `json:"observed_subject,omitempty"`
	ObservedIssuer    string   `json:"observed_issuer,omitempty"`
	ObservedSANs      []string `json:"observed_sans,omitempty"`
	ObservedNotAfter  string   `json:"observed_not_after,omitempty"`
	ObservedSHA256    string   `json:"observed_sha256,omitempty"`
	ChainVerified     bool     `json:"chain_verified"`
	ChainVerifyError  string   `json:"chain_verify_error,omitempty"`
	DiskMatchesLive   bool     `json:"disk_matches_live"`
}

// TLSDNSInfo captures DNS-only resolution output. No network connection is ever
// initiated toward resolved public IPs.
type TLSDNSInfo struct {
	Resolved bool     `json:"resolved"`
	IPs      []string `json:"ips,omitempty"`
	Error    string   `json:"error,omitempty"`
	Note     string   `json:"note"`
}

type tlsDialFunc func(ctx context.Context, network, addr string, cfg *tls.Config) (*tls.Conn, error)
type hostLookupFunc func(ctx context.Context, host string) ([]string, error)

// DiagnoseDomain executes a read-only 3-way TLS diagnostic for domain.
// Production always dials 127.0.0.1:443 with SNI set to the validated domain
// and never dials public DNS IPs (anti-SSRF).
func (s *Service) DiagnoseDomain(ctx context.Context, domain string) (*TLSDiagReport, error) {
	return diagnoseDomainWithDialer(ctx, s.certsRoot, domain, defaultLocalTLSAddr, nil, nil, nil)
}

// diagnoseDomainWithDialer runs the 3-way diagnostic with injectable localAddr,
// dialer, DNS lookup, and verification root pool for deterministic testing.
func diagnoseDomainWithDialer(
	ctx context.Context,
	certsRoot string,
	domain string,
	localAddr string,
	dial tlsDialFunc,
	lookup hostLookupFunc,
	roots *x509.CertPool,
) (*TLSDiagReport, error) {
	domain = strings.TrimSpace(strings.ToLower(domain))
	if err := ols.ValidateDomain(domain); err != nil {
		return nil, fmt.Errorf("invalid domain: %w", err)
	}
	if localAddr == "" {
		localAddr = defaultLocalTLSAddr
	}
	if dial == nil {
		netDialer := &net.Dialer{Timeout: tlsDiagStepTimeout}
		tlsDialer := &tls.Dialer{NetDialer: netDialer}
		dial = func(dctx context.Context, network, addr string, cfg *tls.Config) (*tls.Conn, error) {
			d := *tlsDialer
			d.Config = cfg
			conn, err := d.DialContext(dctx, network, addr)
			if err != nil {
				return nil, err
			}
			tc, ok := conn.(*tls.Conn)
			if !ok {
				_ = conn.Close()
				return nil, fmt.Errorf("unexpected connection type %T", conn)
			}
			return tc, nil
		}
	}
	if lookup == nil {
		lookup = net.DefaultResolver.LookupHost
	}

	budgetCtx, cancelBudget := context.WithTimeout(ctx, tlsDiagTotalBudget)
	defer cancelBudget()

	now := time.Now().UTC()
	report := &TLSDiagReport{
		Domain:    domain,
		CheckedAt: now.Format(time.RFC3339),
		DiskCert:  inspectDiskCert(certsRoot, domain, now),
		LocalHandshake: TLSLocalProbeInfo{
			TargetAddr: localAddr,
		},
		PublicDNS: TLSDNSInfo{
			Note: "DNS-only lookup; no connection is made to public IPs. If using Cloudflare or another CDN, public IPs differing from this host is normal.",
		},
	}

	// Probe 1: Independent TLS 1.3 PQC handshake (X25519MLKEM768).
	// Go 1.27.5 ignores CurvePreferences order, so PQC and classic fallback MUST be probed separately.
	var observedState *tls.ConnectionState
	pqcState, pqcErr := probeLocalTLS(budgetCtx, dial, localAddr, domain, tls.X25519MLKEM768)
	if pqcErr != nil {
		report.LocalHandshake.PQCError = pqcErr.Error()
	} else {
		report.LocalHandshake.PQCCurve = pqcState.CurveID.String()
		if pqcState.CurveID == tls.X25519MLKEM768 {
			report.LocalHandshake.PQCEnabled = true
		}
		observedState = &pqcState
	}

	// Probe 2: Independent TLS 1.3 classic fallback handshake (X25519).
	classicState, classicErr := probeLocalTLS(budgetCtx, dial, localAddr, domain, tls.X25519)
	if classicErr != nil {
		report.LocalHandshake.ClassicError = classicErr.Error()
	} else {
		report.LocalHandshake.ClassicCurve = classicState.CurveID.String()
		if classicState.CurveID == tls.X25519 {
			report.LocalHandshake.ClassicFallbackOK = true
		} else {
			report.LocalHandshake.ClassicError = fmt.Sprintf("unexpected classic fallback curve %s (expected X25519)", classicState.CurveID.String())
		}
		if observedState == nil {
			observedState = &classicState
		}
	}

	// Populate observed certificate metadata and run independent chain verification.
	if observedState != nil {
		report.LocalHandshake.TLSVersion = tls.VersionName(observedState.Version)
		if len(observedState.PeerCertificates) > 0 {
			leaf := observedState.PeerCertificates[0]
			report.LocalHandshake.ObservedSubject = leaf.Subject.String()
			report.LocalHandshake.ObservedIssuer = leaf.Issuer.String()
			report.LocalHandshake.ObservedSANs = certSANs(leaf)
			report.LocalHandshake.ObservedNotAfter = leaf.NotAfter.UTC().Format(time.RFC3339)
			report.LocalHandshake.ObservedSHA256 = certFingerprintSHA256(leaf)

			if err := verifyPeerChain(observedState.PeerCertificates, domain, roots, now); err != nil {
				report.LocalHandshake.ChainVerified = false
				report.LocalHandshake.ChainVerifyError = err.Error()
			} else {
				report.LocalHandshake.ChainVerified = true
			}

			if report.DiskCert.Exists && report.DiskCert.SHA256 != "" &&
				report.DiskCert.SHA256 == report.LocalHandshake.ObservedSHA256 {
				report.LocalHandshake.DiskMatchesLive = true
			}
		}
	}

	// Step 3: DNS-only public resolution (strictly capped at 3s).
	dnsCtx, cancelDNS := context.WithTimeout(budgetCtx, tlsDiagStepTimeout)
	ips, dnsErr := lookup(dnsCtx, domain)
	cancelDNS()
	if dnsErr != nil {
		report.PublicDNS.Error = dnsErr.Error()
	} else if len(ips) > 0 {
		report.PublicDNS.Resolved = true
		report.PublicDNS.IPs = ips
	}

	// Build warnings & summary.
	var warnings []string
	if !report.DiskCert.Exists {
		if report.DiskCert.Error != "" {
			warnings = append(warnings, "disk certificate error: "+report.DiskCert.Error)
		} else {
			warnings = append(warnings, "disk certificate not found")
		}
	} else if report.DiskCert.DaysRemaining < 15 {
		warnings = append(warnings, fmt.Sprintf("disk certificate expires in %d day(s)", report.DiskCert.DaysRemaining))
	}

	if observedState == nil {
		warnings = append(warnings, "local TLS handshake failed for both PQC and classic fallback")
	} else {
		if !report.LocalHandshake.PQCEnabled {
			warnings = append(warnings, "TLS 1.3 PQC (X25519MLKEM768) not negotiated on local endpoint")
		}
		if !report.LocalHandshake.ClassicFallbackOK {
			warnings = append(warnings, "TLS 1.3 classic fallback (X25519) handshake failed")
		}
		if !report.LocalHandshake.ChainVerified {
			warnings = append(warnings, "observed certificate chain failed verification: "+report.LocalHandshake.ChainVerifyError)
		}
		if report.DiskCert.Exists && !report.LocalHandshake.DiskMatchesLive {
			warnings = append(warnings, "disk certificate SHA-256 fingerprint does not match live handshake certificate")
		}
	}

	if !report.PublicDNS.Resolved {
		warnings = append(warnings, "public DNS lookup did not resolve domain")
	}

	report.Warnings = warnings
	report.Summary = buildTLSDiagSummary(report)
	return report, nil
}

func probeLocalTLS(
	parentCtx context.Context,
	dial tlsDialFunc,
	addr string,
	sni string,
	curve tls.CurveID,
) (tls.ConnectionState, error) {
	stepCtx, cancel := context.WithTimeout(parentCtx, tlsDiagStepTimeout)
	defer cancel()

	// InsecureSkipVerify is used ONLY to inspect the observed certificate and negotiated curve;
	// trust-chain validation is performed independently via verifyPeerChain.
	cfg := &tls.Config{
		ServerName:         sni,
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{curve},
		InsecureSkipVerify: true, //nolint:gosec // observation probe only; chain is verified separately
	}
	conn, err := dial(stepCtx, "tcp", addr, cfg)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()

	if deadline, ok := stepCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if err := conn.HandshakeContext(stepCtx); err != nil {
		return tls.ConnectionState{}, err
	}
	return conn.ConnectionState(), nil
}

func verifyPeerChain(peerCerts []*x509.Certificate, domain string, roots *x509.CertPool, now time.Time) error {
	if len(peerCerts) == 0 {
		return fmt.Errorf("server presented no certificates")
	}
	intermediates := x509.NewCertPool()
	for _, c := range peerCerts[1:] {
		intermediates.AddCert(c)
	}
	opts := x509.VerifyOptions{
		DNSName:       domain,
		Intermediates: intermediates,
		Roots:         roots,
		CurrentTime:   now,
	}
	_, err := peerCerts[0].Verify(opts)
	return err
}

func inspectDiskCert(certsRoot, domain string, now time.Time) TLSDiskCertInfo {
	var info TLSDiskCertInfo
	if certsRoot == "" {
		info.Error = "certificate root is not configured"
		return info
	}
	rootClean := filepath.Clean(certsRoot)
	fullPath := filepath.Clean(filepath.Join(rootClean, domain, "fullchain.pem"))
	rel, err := filepath.Rel(rootClean, fullPath)
	if err != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		info.Error = "certificate path escapes certsRoot"
		return info
	}

	fi, err := os.Lstat(fullPath)
	if err != nil {
		if !os.IsNotExist(err) {
			info.Error = err.Error()
		}
		return info
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		info.Error = "refusing symlink or non-regular certificate file"
		return info
	}

	data, err := os.ReadFile(fullPath)
	if err != nil {
		info.Error = err.Error()
		return info
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		info.Error = "failed to decode leaf certificate PEM"
		return info
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		info.Error = fmt.Sprintf("invalid leaf certificate: %v", err)
		return info
	}

	info.Exists = true
	info.Subject = cert.Subject.String()
	info.Issuer = cert.Issuer.String()
	info.SANs = certSANs(cert)
	info.NotBefore = cert.NotBefore.UTC().Format(time.RFC3339)
	info.NotAfter = cert.NotAfter.UTC().Format(time.RFC3339)
	info.DaysRemaining = int(math.Floor(cert.NotAfter.Sub(now).Hours() / 24))
	info.SHA256 = certFingerprintSHA256(cert)
	return info
}

func certSANs(cert *x509.Certificate) []string {
	out := make([]string, 0, len(cert.DNSNames)+len(cert.IPAddresses))
	out = append(out, cert.DNSNames...)
	for _, ip := range cert.IPAddresses {
		out = append(out, ip.String())
	}
	return out
}

func certFingerprintSHA256(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

func buildTLSDiagSummary(r *TLSDiagReport) string {
	parts := make([]string, 0, 5)
	if r.DiskCert.Exists {
		parts = append(parts, fmt.Sprintf("disk cert valid (%dd left)", r.DiskCert.DaysRemaining))
	} else {
		parts = append(parts, "disk cert missing")
	}
	if r.LocalHandshake.PQCEnabled {
		parts = append(parts, "PQC X25519MLKEM768 active")
	} else {
		parts = append(parts, "PQC unavailable")
	}
	if r.LocalHandshake.ClassicFallbackOK {
		parts = append(parts, "X25519 fallback ok")
	} else {
		parts = append(parts, "X25519 fallback failed")
	}
	if r.LocalHandshake.ChainVerified {
		parts = append(parts, "chain verified")
	} else {
		parts = append(parts, "chain unverified")
	}
	if r.DiskCert.Exists {
		if r.LocalHandshake.DiskMatchesLive {
			parts = append(parts, "disk matches live")
		} else {
			parts = append(parts, "disk/live mismatch")
		}
	}
	return strings.Join(parts, "; ")
}
