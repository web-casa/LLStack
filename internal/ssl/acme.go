package ssl

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
)

// Solver serves ACME HTTP-01 challenge responses under /.well-known/acme-challenge/<token>.
type Solver interface {
	Present(ctx context.Context, domain, token, keyAuth string) error
	CleanUp(ctx context.Context, domain, token, keyAuth string) error
}

// LocalSolver writes ACME HTTP-01 tokens into a dedicated webroot (default /srv/llstack/acme,
// 0755 llstack:llstack, SELinux llstack_acme_t) readable by LiteHTTPD workers.
type LocalSolver struct {
	AcmeDir string
}

// NewLocalSolver creates a LocalSolver and ensures acmeDir exists with 0755 permissions.
func NewLocalSolver(acmeDir string) (*LocalSolver, error) {
	if strings.TrimSpace(acmeDir) == "" {
		return nil, errors.New("acme webroot directory must not be empty")
	}
	if err := os.MkdirAll(acmeDir, 0o755); err != nil {
		return nil, fmt.Errorf("create acme webroot %s: %w", acmeDir, err)
	}
	// Explicitly override strict daemon umask (0027) so LiteHTTPD nobody workers can traverse acmeDir.
	if err := os.Chmod(acmeDir, 0o755); err != nil {
		return nil, fmt.Errorf("chmod acme webroot %s: %w", acmeDir, err)
	}
	return &LocalSolver{AcmeDir: acmeDir}, nil
}

// Present writes the HTTP-01 token response with explicit 0644 permissions (immune to daemon UMask=0027).
func (s *LocalSolver) Present(ctx context.Context, domain, token, keyAuth string) error {
	if token == "" || strings.ContainsAny(token, "/\\\x00") || strings.Contains(token, "..") {
		return fmt.Errorf("invalid acme challenge token: %q", token)
	}
	cleanDir := path.Clean(s.AcmeDir)
	filePath := path.Join(cleanDir, token)
	if !strings.HasPrefix(filePath, cleanDir+string(os.PathSeparator)) {
		return fmt.Errorf("invalid acme challenge token path: %q", token)
	}
	if err := os.WriteFile(filePath, []byte(keyAuth), 0o644); err != nil {
		return fmt.Errorf("write acme challenge token: %w", err)
	}
	if err := os.Chmod(filePath, 0o644); err != nil {
		_ = os.Remove(filePath)
		return fmt.Errorf("chmod acme challenge token: %w", err)
	}
	return nil
}

// CleanUp removes the HTTP-01 token file after authorization completes.
func (s *LocalSolver) CleanUp(ctx context.Context, domain, token, keyAuth string) error {
	if token == "" || strings.ContainsAny(token, "/\\\x00") || strings.Contains(token, "..") {
		return nil
	}
	cleanDir := path.Clean(s.AcmeDir)
	filePath := path.Join(cleanDir, token)
	if !strings.HasPrefix(filePath, cleanDir+string(os.PathSeparator)) {
		return nil
	}
	if err := os.Remove(filePath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// LetsEncryptClient obtains and renews TLS certificates via ACME HTTP-01.
// Supports Let's Encrypt production by default or private ACME CAs (e.g. StepCA / Pebble)
// via DirectoryURL + root-owned CABundlePath (never disables TLS certificate verification).
// When AccountStore is configured, ECDSA P-256 account keys are encrypted-at-rest and reused
// per normalized DirectoryURL to avoid Let's Encrypt New-Account rate limits.
type LetsEncryptClient struct {
	DirectoryURL string
	Contact      string
	CABundlePath string
	HTTPClient   *http.Client
	Solver       Solver
	AccountStore AccountKeyStore

	acctMu sync.Mutex
}

// NewLetsEncryptClient creates an ACME client targeting Let's Encrypt production by default.
func NewLetsEncryptClient(contact string, solver Solver) *LetsEncryptClient {
	return &LetsEncryptClient{
		DirectoryURL: acme.LetsEncryptURL,
		Contact:      contact,
		Solver:       solver,
	}
}

func (c *LetsEncryptClient) resolveHTTPClient() (*http.Client, error) {
	if c.HTTPClient != nil {
		return c.HTTPClient, nil
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSHandshakeTimeout = 15 * time.Second
	if strings.TrimSpace(c.CABundlePath) != "" {
		pemBytes, err := os.ReadFile(c.CABundlePath)
		if err != nil {
			return nil, fmt.Errorf("read acme ca bundle %s: %w", c.CABundlePath, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("no valid PEM certificates in acme ca bundle %s", c.CABundlePath)
		}
		tr.TLSClientConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    pool,
		}
	}
	return &http.Client{
		Transport: tr,
		Timeout:   30 * time.Second,
	}, nil
}

func (c *LetsEncryptClient) loadOrCreateAccountKey(ctx context.Context, dirURL string) (crypto.Signer, error) {
	if c.AccountStore == nil {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate acme account key: %w", err)
		}
		return key, nil
	}
	c.acctMu.Lock()
	defer c.acctMu.Unlock()

	existing, err := c.AccountStore.LoadAccountKey(ctx, dirURL)
	if err != nil {
		// Fail-closed: never overwrite corrupted/unreadable/plaintext keys silently.
		return nil, err
	}
	if existing != nil {
		return existing, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate acme account key: %w", err)
	}
	// Persist before contacting the CA so we never register an orphaned account.
	if err := c.AccountStore.SaveAccountKey(ctx, dirURL, key); err != nil {
		return nil, err
	}
	return key, nil
}

// RotateAccountKey explicitly replaces the persisted ACME account key for the configured DirectoryURL.
// Intended for audited operator recovery if an upstream ACME account was deactivated or master.key changed.
func (c *LetsEncryptClient) RotateAccountKey(ctx context.Context) error {
	if c.AccountStore == nil {
		return errors.New("acme account store is not configured")
	}
	dirURL := NormalizeDirectoryURL(c.DirectoryURL)
	c.acctMu.Lock()
	defer c.acctMu.Unlock()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate replacement acme account key: %w", err)
	}
	return c.AccountStore.SaveAccountKey(ctx, dirURL, key)
}

func (c *LetsEncryptClient) createRegisteredClient(ctx context.Context) (*acme.Client, error) {
	dirURL := NormalizeDirectoryURL(c.DirectoryURL)
	key, err := c.loadOrCreateAccountKey(ctx, dirURL)
	if err != nil {
		return nil, err
	}
	httpClient, err := c.resolveHTTPClient()
	if err != nil {
		return nil, err
	}
	client := &acme.Client{
		Key:          key,
		DirectoryURL: dirURL,
		HTTPClient:   httpClient,
	}

	// RFC 8555 §7.3.1: Probe existing account first via onlyReturnExisting (GetReg)
	// and cache client.KID so subsequent AuthorizeOrder calls do not repeat newAccount lookups.
	reg, err := client.GetReg(ctx, "")
	if err == nil {
		if reg.Status != "" && reg.Status != acme.StatusValid {
			return nil, fmt.Errorf("acme account status is %q (not valid); rotate ACME account key before retrying", reg.Status)
		}
		if reg.URI != "" {
			client.KID = acme.KeyID(reg.URI)
		}
		return client, nil
	}
	if !errors.Is(err, acme.ErrNoAccount) {
		return nil, fmt.Errorf("acme account lookup: %w", err)
	}

	acct := &acme.Account{}
	if strings.TrimSpace(c.Contact) != "" {
		acct.Contact = []string{"mailto:" + strings.TrimSpace(c.Contact)}
	}
	reg, err = client.Register(ctx, acct, acme.AcceptTOS)
	if errors.Is(err, acme.ErrAccountAlreadyExists) {
		reg, err = client.GetReg(ctx, "")
	}
	if err != nil {
		return nil, fmt.Errorf("acme register: %w", err)
	}
	if reg != nil {
		if reg.Status != "" && reg.Status != acme.StatusValid {
			return nil, fmt.Errorf("acme account status is %q (not valid); rotate ACME account key before retrying", reg.Status)
		}
		if reg.URI != "" {
			client.KID = acme.KeyID(reg.URI)
		}
	}
	return client, nil
}

// Obtain requests a new certificate and ECDSA P-256 private key via ACME HTTP-01.
func (c *LetsEncryptClient) Obtain(ctx context.Context, domain string) (certPEM, keyPEM []byte, err error) {
	if c.Solver == nil {
		return nil, nil, errors.New("acme solver is not configured")
	}

	client, err := c.createRegisteredClient(ctx)
	if err != nil {
		return nil, nil, err
	}

	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(domain))
	if err != nil {
		return nil, nil, fmt.Errorf("acme authorize order: %w", err)
	}

	for _, authzURL := range order.AuthzURLs {
		authz, err := client.GetAuthorization(ctx, authzURL)
		if err != nil {
			return nil, nil, fmt.Errorf("acme fetch authorization: %w", err)
		}
		if authz.Status == acme.StatusValid {
			continue
		}
		var challenge *acme.Challenge
		for _, ch := range authz.Challenges {
			if ch.Type == "http-01" {
				challenge = ch
				break
			}
		}
		if challenge == nil {
			return nil, nil, fmt.Errorf("acme http-01 challenge not offered for %s", domain)
		}

		keyAuth, err := client.HTTP01ChallengeResponse(challenge.Token)
		if err != nil {
			return nil, nil, fmt.Errorf("compute acme http-01 keyAuth: %w", err)
		}

		// Present and immediately clean up at the end of this authorization iteration.
		if err := func() error {
			if err := c.Solver.Present(ctx, domain, challenge.Token, keyAuth); err != nil {
				return fmt.Errorf("acme solver present: %w", err)
			}
			defer c.Solver.CleanUp(context.Background(), domain, challenge.Token, keyAuth)

			if _, err := client.Accept(ctx, challenge); err != nil {
				return fmt.Errorf("acme challenge accept: %w", err)
			}
			if _, err := client.WaitAuthorization(ctx, authzURL); err != nil {
				return fmt.Errorf("acme wait authorization: %w", err)
			}
			return nil
		}(); err != nil {
			return nil, nil, err
		}
	}

	order, err = client.WaitOrder(ctx, order.URI)
	if err != nil {
		return nil, nil, fmt.Errorf("acme wait order: %w", err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate certificate key: %w", err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: domain},
		DNSNames: []string{domain},
	}, key)
	if err != nil {
		return nil, nil, fmt.Errorf("create certificate request: %w", err)
	}

	var der [][]byte
	if order.Status == acme.StatusValid && order.CertURL != "" {
		der, err = client.FetchCert(ctx, order.CertURL, true)
	} else {
		der, _, err = client.CreateCertFromOrder(ctx, order, csr, true)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("acme finalize certificate: %w", err)
	}

	var certBuf bytes.Buffer
	for _, b := range der {
		pem.Encode(&certBuf, &pem.Block{Type: "CERTIFICATE", Bytes: b})
	}

	keyDer, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	var keyBuf bytes.Buffer
	pem.Encode(&keyBuf, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDer})

	return certBuf.Bytes(), keyBuf.Bytes(), nil
}

// Renew obtains a fresh certificate and fresh ECDSA private key for domain.
func (c *LetsEncryptClient) Renew(ctx context.Context, domain string, oldCertPEM []byte) (certPEM, keyPEM []byte, err error) {
	return c.Obtain(ctx, domain)
}
