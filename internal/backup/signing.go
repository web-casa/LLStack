package backup

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	backupSigDomain = "llstack-backup-sig-v1"
	sigFileSuffix   = ".sig.json"
)

// SigningKeyEntry stores one versioned Ed25519 keypair in the keyring.
// Retired keys retain only their public key so historic backups remain verifiable
// while their private material is zeroed/discarded upon rotation.
type SigningKeyEntry struct {
	Version       string `json:"version"`
	PublicKeyB64  string `json:"public_key_b64"`
	PrivateKeyB64 string `json:"private_key_b64,omitempty"`
	CreatedAt     string `json:"created_at"`
	RetiredAt     string `json:"retired_at,omitempty"`
}

// PublicSigningKey is the non-secret view exported over the API.
type PublicSigningKey struct {
	Version      string `json:"version"`
	PublicKeyB64 string `json:"public_key_b64"`
	Fingerprint  string `json:"fingerprint"`
	Active       bool   `json:"active"`
	CreatedAt    string `json:"created_at"`
	RetiredAt    string `json:"retired_at,omitempty"`
}

type keyringDisk struct {
	ActiveVersion string            `json:"active_version"`
	Keys          []SigningKeyEntry `json:"keys"`
}

// SigningKeyring manages versioned Ed25519 signing keys completely separated
// from the backup AEAD encryption key (master.key).
type SigningKeyring struct {
	mu     sync.RWMutex
	path   string
	active string
	keys   []SigningKeyEntry
}

// LoadOrCreateSigningKeyring loads an existing Ed25519 keyring from disk or
// atomically generates an initial v1 keypair with 0600 permissions.
func LoadOrCreateSigningKeyring(path string) (*SigningKeyring, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("signing keyring path is required")
	}
	kr := &SigningKeyring{path: path}
	fi, statErr := os.Lstat(path)
	if statErr == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return nil, errors.New("refusing symlink or non-regular signing keyring file")
		}
		if fi.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("insecure signing keyring permissions %04o (must be 0600)", fi.Mode().Perm())
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read signing keyring: %w", err)
		}
		var disk keyringDisk
		if err := json.Unmarshal(raw, &disk); err != nil {
			return nil, fmt.Errorf("parse signing keyring: %w", err)
		}
		if disk.ActiveVersion == "" || len(disk.Keys) == 0 {
			return nil, errors.New("signing keyring is empty or missing active_version")
		}
		foundActive := false
		for _, k := range disk.Keys {
			if k.Version == "" || k.PublicKeyB64 == "" {
				return nil, errors.New("invalid signing key entry in keyring")
			}
			pub, decErr := base64.StdEncoding.DecodeString(k.PublicKeyB64)
			if decErr != nil || len(pub) != ed25519.PublicKeySize {
				return nil, fmt.Errorf("corrupt public key for version %s", k.Version)
			}
			if k.Version == disk.ActiveVersion {
				priv, pErr := base64.StdEncoding.DecodeString(k.PrivateKeyB64)
				if pErr != nil || len(priv) != ed25519.PrivateKeySize {
					return nil, fmt.Errorf("corrupt active private key for version %s", k.Version)
				}
				derivedPub := ed25519.PrivateKey(priv).Public().(ed25519.PublicKey)
				if !bytes.Equal(derivedPub, pub) {
					return nil, fmt.Errorf("active private/public key mismatch for version %s", k.Version)
				}
				foundActive = true
			}
		}
		if !foundActive {
			return nil, fmt.Errorf("active key version %q not found in keyring", disk.ActiveVersion)
		}
		kr.active = disk.ActiveVersion
		kr.keys = disk.Keys
		return kr, nil
	}
	if !os.IsNotExist(statErr) {
		return nil, fmt.Errorf("stat signing keyring: %w", statErr)
	}

	entry, err := generateKeyEntry("v1")
	if err != nil {
		return nil, err
	}
	kr.active = entry.Version
	kr.keys = []SigningKeyEntry{entry}
	if err := kr.persistLocked(); err != nil {
		return nil, err
	}
	return kr, nil
}

func generateKeyEntry(version string) (SigningKeyEntry, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return SigningKeyEntry{}, fmt.Errorf("generate ed25519 key: %w", err)
	}
	return SigningKeyEntry{
		Version:       version,
		PublicKeyB64:  base64.StdEncoding.EncodeToString(pub),
		PrivateKeyB64: base64.StdEncoding.EncodeToString(priv),
		CreatedAt:     time.Now().UTC().Format(time.RFC3339),
	}, nil
}

func (k *SigningKeyring) persistLocked() error {
	dir := filepath.Dir(k.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create keyring dir: %w", err)
	}
	data, err := json.MarshalIndent(keyringDisk{
		ActiveVersion: k.active,
		Keys:          k.keys,
	}, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".keyring-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, k.path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	cleanup = false
	return nil
}

// ActiveKeyVersion returns the current active signing key version (e.g. "v1").
func (k *SigningKeyring) ActiveKeyVersion() string {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.active
}

// ActivePublicKeyB64 returns the base64 public key of the active signing key.
func (k *SigningKeyring) ActivePublicKeyB64() string {
	k.mu.RLock()
	defer k.mu.RUnlock()
	for _, e := range k.keys {
		if e.Version == k.active {
			return e.PublicKeyB64
		}
	}
	return ""
}

// ExportPublicKeys returns all active and historical public keys (never private keys).
func (k *SigningKeyring) ExportPublicKeys() []PublicSigningKey {
	k.mu.RLock()
	defer k.mu.RUnlock()
	out := make([]PublicSigningKey, 0, len(k.keys))
	for _, e := range k.keys {
		pubBytes, _ := base64.StdEncoding.DecodeString(e.PublicKeyB64)
		sum := sha256.Sum256(pubBytes)
		out = append(out, PublicSigningKey{
			Version:      e.Version,
			PublicKeyB64: e.PublicKeyB64,
			Fingerprint:  hex.EncodeToString(sum[:8]),
			Active:       e.Version == k.active,
			CreatedAt:    e.CreatedAt,
			RetiredAt:    e.RetiredAt,
		})
	}
	return out
}

// Rotate generates a new Ed25519 keypair, retires prior private keys (retaining
// their public keys so historical signatures still verify), and persists atomically.
func (k *SigningKeyring) Rotate() (PublicSigningKey, error) {
	k.mu.Lock()
	defer k.mu.Unlock()

	nextNum := 1
	for _, e := range k.keys {
		if strings.HasPrefix(e.Version, "v") {
			if n, err := strconv.Atoi(strings.TrimPrefix(e.Version, "v")); err == nil && n >= nextNum {
				nextNum = n + 1
			}
		}
	}
	nextVer := fmt.Sprintf("v%d", nextNum)
	entry, err := generateKeyEntry(nextVer)
	if err != nil {
		return PublicSigningKey{}, err
	}

	now := time.Now().UTC().Format(time.RFC3339)
	updated := make([]SigningKeyEntry, len(k.keys), len(k.keys)+1)
	copy(updated, k.keys)
	for i := range updated {
		if updated[i].PrivateKeyB64 != "" {
			updated[i].PrivateKeyB64 = ""
			if updated[i].RetiredAt == "" {
				updated[i].RetiredAt = now
			}
		}
	}
	updated = append(updated, entry)

	prevActive := k.active
	prevKeys := k.keys
	k.active = nextVer
	k.keys = updated
	if err := k.persistLocked(); err != nil {
		k.active = prevActive
		k.keys = prevKeys
		return PublicSigningKey{}, err
	}

	pubBytes, _ := base64.StdEncoding.DecodeString(entry.PublicKeyB64)
	sum := sha256.Sum256(pubBytes)
	return PublicSigningKey{
		Version:      entry.Version,
		PublicKeyB64: entry.PublicKeyB64,
		Fingerprint:  hex.EncodeToString(sum[:8]),
		Active:       true,
		CreatedAt:    entry.CreatedAt,
	}, nil
}

// SignPayload signs arbitrary bytes using domain separation to prevent
// cross-protocol signature replay between backup manifests and audit checkpoints.
func (k *SigningKeyring) SignPayload(domain string, payload []byte) (keyVersion string, sigB64 string, err error) {
	ver, _, sig, err := k.SignPayloadWithPublic(domain, payload)
	return ver, sig, err
}

// SignPayloadWithPublic atomically signs payload and returns the matching
// (keyVersion, publicKeyB64, signatureB64) tuple under a single read lock.
func (k *SigningKeyring) SignPayloadWithPublic(domain string, payload []byte) (keyVersion, pubKeyB64, sigB64 string, err error) {
	if domain == "" {
		return "", "", "", errors.New("signature domain is required")
	}
	k.mu.RLock()
	defer k.mu.RUnlock()

	for _, e := range k.keys {
		if e.Version == k.active {
			priv, decErr := base64.StdEncoding.DecodeString(e.PrivateKeyB64)
			if decErr != nil || len(priv) != ed25519.PrivateKeySize {
				return "", "", "", errors.New("active signing key is unavailable")
			}
			defer clear(priv)
			msg := domainSeparatedMessage(domain, payload)
			sig := ed25519.Sign(ed25519.PrivateKey(priv), msg)
			return e.Version, e.PublicKeyB64, base64.StdEncoding.EncodeToString(sig), nil
		}
	}
	return "", "", "", errors.New("no active signing key found")
}

// VerifyPayload verifies an Ed25519 signature against the specified key version.
func (k *SigningKeyring) VerifyPayload(domain, keyVersion string, payload []byte, sigB64 string) error {
	if domain == "" || keyVersion == "" || sigB64 == "" {
		return errors.New("missing domain, key_version, or signature")
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("invalid ed25519 signature encoding")
	}

	k.mu.RLock()
	var pubB64 string
	for _, e := range k.keys {
		if e.Version == keyVersion {
			pubB64 = e.PublicKeyB64
			break
		}
	}
	k.mu.RUnlock()

	if pubB64 == "" {
		return fmt.Errorf("unknown signing key version %q", keyVersion)
	}
	pub, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("corrupt public key for version %q", keyVersion)
	}
	msg := domainSeparatedMessage(domain, payload)
	if !ed25519.Verify(ed25519.PublicKey(pub), msg, sig) {
		return errors.New("ed25519 signature verification failed")
	}
	return nil
}

func domainSeparatedMessage(domain string, payload []byte) []byte {
	// Prefix with domain length + domain + NUL + payload so boundaries are unambiguous.
	prefix := fmt.Sprintf("%d:%s\x00", len(domain), domain)
	out := make([]byte, 0, len(prefix)+len(payload))
	out = append(out, prefix...)
	out = append(out, payload...)
	return out
}

// SignedManifest is stored alongside every signed encrypted backup as `<backup>.sig.json`.
type SignedManifest struct {
	SchemaVersion int    `json:"schema_version"`
	BackupName    string `json:"backup_name"`
	SiteID        string `json:"site_id"`
	Kind          string `json:"kind"`
	Storage       string `json:"storage"`
	SizeBytes     int64  `json:"size_bytes"`
	SHA256        string `json:"sha256"`
	CreatedAt     string `json:"created_at"`
	KeyVersion    string `json:"key_version"`
	SignatureB64  string `json:"signature_b64"`
}

func (m SignedManifest) canonicalBytes() ([]byte, error) {
	return json.Marshal([]any{
		m.SchemaVersion,
		m.BackupName,
		m.SiteID,
		m.Kind,
		m.Storage,
		m.SizeBytes,
		m.SHA256,
		m.CreatedAt,
		m.KeyVersion,
	})
}

// SignManifest computes the Ed25519 signature over a backup manifest and fills
// KeyVersion and SignatureB64.
func (k *SigningKeyring) SignManifest(m SignedManifest) (SignedManifest, error) {
	if m.SchemaVersion == 0 {
		m.SchemaVersion = 1
	}
	if m.CreatedAt == "" {
		m.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	m.KeyVersion = k.ActiveKeyVersion()
	canonical, err := m.canonicalBytes()
	if err != nil {
		return SignedManifest{}, err
	}
	ver, sig, err := k.SignPayload(backupSigDomain, canonical)
	if err != nil {
		return SignedManifest{}, err
	}
	m.KeyVersion = ver
	m.SignatureB64 = sig
	return m, nil
}

// VerifyManifest verifies a SignedManifest's Ed25519 signature and binds it to
// the expected siteID, backupName, optional kind/storage, sizeBytes, and encrypted blob sha256Hex.
func (k *SigningKeyring) VerifyManifest(m SignedManifest, expectedSiteID, expectedBackupName string, expectedSize int64, actualSHA256 string) error {
	return k.VerifyManifestStrict(m, expectedSiteID, expectedBackupName, "", "", expectedSize, actualSHA256)
}

// VerifyManifestStrict verifies signature plus full metadata binding (site, name, kind, storage, size, sha256).
func (k *SigningKeyring) VerifyManifestStrict(m SignedManifest, expectedSiteID, expectedBackupName, expectedKind, expectedStorage string, expectedSize int64, actualSHA256 string) error {
	if m.SchemaVersion != 1 {
		return fmt.Errorf("unsupported manifest schema version: %d", m.SchemaVersion)
	}
	if m.SiteID != expectedSiteID {
		return fmt.Errorf("manifest site_id mismatch: got %q, want %q", m.SiteID, expectedSiteID)
	}
	if m.BackupName != expectedBackupName {
		return fmt.Errorf("manifest backup_name mismatch: got %q, want %q", m.BackupName, expectedBackupName)
	}
	if expectedKind != "" && m.Kind != expectedKind {
		return fmt.Errorf("manifest kind mismatch: got %q, want %q", m.Kind, expectedKind)
	}
	if expectedStorage != "" && m.Storage != expectedStorage {
		return fmt.Errorf("manifest storage mismatch: got %q, want %q", m.Storage, expectedStorage)
	}
	if m.SizeBytes != expectedSize {
		return fmt.Errorf("manifest size_bytes mismatch: got %d, want %d", m.SizeBytes, expectedSize)
	}
	if !strings.EqualFold(m.SHA256, actualSHA256) {
		return errors.New("backup blob SHA-256 does not match signed manifest")
	}
	canonical, err := m.canonicalBytes()
	if err != nil {
		return err
	}
	return k.VerifyPayload(backupSigDomain, m.KeyVersion, canonical, m.SignatureB64)
}

// ManifestFileName returns the sidecar signature file name for a backup object.
func ManifestFileName(backupName string) string {
	return backupName + sigFileSuffix
}

// LoadVerifyOnlyKeyring loads public Ed25519 verification keys from either a
// backup-signing-keyring.json file (private keys ignored/not required) or a JSON
// array / object exported by GET /api/v1/backups/signing-keys.
func LoadVerifyOnlyKeyring(path string) (*SigningKeyring, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("signing keys path is required")
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("stat signing keys: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, errors.New("refusing symlink or non-regular signing keys file")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read signing keys: %w", err)
	}

	var entries []SigningKeyEntry
	var disk keyringDisk
	if err := json.Unmarshal(raw, &disk); err == nil && len(disk.Keys) > 0 {
		for _, k := range disk.Keys {
			entries = append(entries, SigningKeyEntry{
				Version:      k.Version,
				PublicKeyB64: k.PublicKeyB64,
				CreatedAt:    k.CreatedAt,
				RetiredAt:    k.RetiredAt,
			})
		}
	} else {
		var pubList []PublicSigningKey
		if err := json.Unmarshal(raw, &pubList); err == nil && len(pubList) > 0 {
			for _, k := range pubList {
				entries = append(entries, SigningKeyEntry{
					Version:      k.Version,
					PublicKeyB64: k.PublicKeyB64,
					CreatedAt:    k.CreatedAt,
					RetiredAt:    k.RetiredAt,
				})
			}
		} else {
			var wrapped struct {
				Keys []PublicSigningKey `json:"keys"`
			}
			if err := json.Unmarshal(raw, &wrapped); err == nil && len(wrapped.Keys) > 0 {
				for _, k := range wrapped.Keys {
					entries = append(entries, SigningKeyEntry{
						Version:      k.Version,
						PublicKeyB64: k.PublicKeyB64,
						CreatedAt:    k.CreatedAt,
						RetiredAt:    k.RetiredAt,
					})
				}
			}
		}
	}
	if len(entries) == 0 {
		return nil, errors.New("no valid Ed25519 public keys found in signing keys file")
	}
	for _, k := range entries {
		if k.Version == "" || k.PublicKeyB64 == "" {
			return nil, errors.New("invalid public key entry (missing version or public_key_b64)")
		}
		pub, decErr := base64.StdEncoding.DecodeString(k.PublicKeyB64)
		if decErr != nil || len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("corrupt Ed25519 public key for version %q", k.Version)
		}
	}
	return &SigningKeyring{keys: entries}, nil
}
