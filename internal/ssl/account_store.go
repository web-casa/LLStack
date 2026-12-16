package ssl

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"golang.org/x/crypto/acme"

	panelcrypto "github.com/web-casa/llstack-panel/internal/crypto"
	"github.com/web-casa/llstack-panel/internal/store"
)

const (
	acmeAccountKeySettingPrefix = "acme.account_key.v1."
	acmeEncSettingPrefix        = "enc2:"
)

// ErrPlaintextAccountKey is returned fail-closed when a stored ACME account key
// is not encrypted with the panel's enc2: XChaCha20-Poly1305 format.
var ErrPlaintextAccountKey = errors.New("stored ACME account key is not encrypted (missing enc2: prefix)")

// AccountKeyStore persists encrypted ACME account private keys scoped by ACME directory URL.
type AccountKeyStore interface {
	LoadAccountKey(ctx context.Context, directoryURL string) (crypto.Signer, error)
	SaveAccountKey(ctx context.Context, directoryURL string, key crypto.Signer) error
	DeleteAccountKey(ctx context.Context, directoryURL string) error
}

// NormalizeDirectoryURL canonicalizes an ACME directory URL (lowercasing scheme/host,
// trimming whitespace and trailing slashes) so equivalent strings share one account slot.
func NormalizeDirectoryURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		s = acme.LetsEncryptURL
	}
	u, err := url.Parse(s)
	if err == nil && u.Scheme != "" && u.Host != "" {
		u.Scheme = strings.ToLower(u.Scheme)
		u.Host = strings.ToLower(u.Host)
		s = u.String()
	}
	return strings.TrimRight(s, "/")
}

// AccountKeySettingKey returns the deterministic system_settings key for directoryURL.
func AccountKeySettingKey(directoryURL string) string {
	norm := NormalizeDirectoryURL(directoryURL)
	sum := sha256.Sum256([]byte(norm))
	return acmeAccountKeySettingPrefix + hex.EncodeToString(sum[:8])
}

// StoreAccountKeyStore persists ACME account keys encrypted-at-rest in SQLite system_settings.
type StoreAccountKeyStore struct {
	store  *store.Store
	cipher *panelcrypto.Cipher
}

// NewStoreAccountKeyStore creates an encrypted SQLite-backed ACME account key store.
func NewStoreAccountKeyStore(st *store.Store, cipher *panelcrypto.Cipher) *StoreAccountKeyStore {
	return &StoreAccountKeyStore{store: st, cipher: cipher}
}

// LoadAccountKey loads and decrypts the persisted ACME account signer for directoryURL.
// Returns (nil, nil) only when no key exists yet; any plaintext, decryption, or parse error fails closed.
func (s *StoreAccountKeyStore) LoadAccountKey(ctx context.Context, directoryURL string) (crypto.Signer, error) {
	if s.store == nil {
		return nil, errors.New("acme account store: database store is nil")
	}
	keyName := AccountKeySettingKey(directoryURL)
	stored, ok, err := s.store.GetSetting(ctx, keyName)
	if err != nil {
		return nil, fmt.Errorf("load acme account key %s: %w", keyName, err)
	}
	if !ok || strings.TrimSpace(stored) == "" {
		return nil, nil
	}
	// Fail-closed: never rely on Cipher.DecryptSetting's legacy plaintext passthrough for private keys.
	if !strings.HasPrefix(stored, acmeEncSettingPrefix) {
		return nil, fmt.Errorf("load acme account key %s: %w", keyName, ErrPlaintextAccountKey)
	}
	if s.cipher == nil {
		return nil, errors.New("load acme account key: encryption cipher unavailable")
	}
	pemText, err := s.cipher.DecryptSetting(stored)
	if err != nil {
		return nil, fmt.Errorf("decrypt acme account key %s (verify master.key or rotate ACME account): %w", keyName, err)
	}
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		return nil, fmt.Errorf("parse acme account key %s: invalid PEM", keyName)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse acme account key %s PKCS8: %w", keyName, err)
	}
	signer, ok := parsed.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("parse acme account key %s: key is not a crypto.Signer", keyName)
	}
	return signer, nil
}

// SaveAccountKey marshals key to PKCS#8 PEM, encrypts it under master.key (enc2:),
// and persists it atomically to system_settings. Fails closed when cipher is nil.
func (s *StoreAccountKeyStore) SaveAccountKey(ctx context.Context, directoryURL string, key crypto.Signer) error {
	if s.store == nil {
		return errors.New("save acme account key: database store is nil")
	}
	if s.cipher == nil {
		return errors.New("save acme account key: encryption cipher unavailable (refusing plaintext storage)")
	}
	if key == nil {
		return errors.New("save acme account key: key must not be nil")
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return fmt.Errorf("marshal acme account key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	clear(der)
	enc, err := s.cipher.EncryptSetting(string(pemBytes))
	clear(pemBytes)
	if err != nil {
		return fmt.Errorf("encrypt acme account key: %w", err)
	}
	if !strings.HasPrefix(enc, acmeEncSettingPrefix) {
		return errors.New("encrypt acme account key: encrypted output missing enc2: prefix")
	}
	keyName := AccountKeySettingKey(directoryURL)
	if err := s.store.SetSetting(ctx, keyName, enc); err != nil {
		return fmt.Errorf("persist acme account key %s: %w", keyName, err)
	}
	return nil
}

// DeleteAccountKey removes the stored account key slot for directoryURL during an explicit rotation.
func (s *StoreAccountKeyStore) DeleteAccountKey(ctx context.Context, directoryURL string) error {
	if s.store == nil {
		return errors.New("delete acme account key: database store is nil")
	}
	keyName := AccountKeySettingKey(directoryURL)
	return s.store.SetSetting(ctx, keyName, "")
}
