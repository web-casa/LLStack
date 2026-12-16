// Package migratev1 implements M5-3: the standalone LLStack v1 -> v2 migration pipeline
// (WAL-safe SQLite snapshot, exact PyCryptodome AES-256-GCM byte-order decryption,
// conflict preflight, zero-mutation dry-run, and atomic rollback-preserving apply).
package migratev1

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	v1EncPrefix = "enc:"
	gcmNonceLen = 12
	gcmTagLen   = 16
)

var (
	// ErrMissingV1Secret indicates enc: values exist in v1 DB but no JWT secret was provided or found.
	ErrMissingV1Secret = errors.New("v1 JWT secret not available to decrypt enc: values (provide --secret, --secret-file, or LLSTACK_JWT_SECRET)")
	// ErrDecryptFailed indicates AES-256-GCM authentication failed (wrong secret or corrupted ciphertext).
	ErrDecryptFailed = errors.New("v1 AES-256-GCM decryption failed (wrong JWT secret or tampered ciphertext)")
)

// IsV1Encrypted reports whether a v1 column value uses the "enc:" AES-256-GCM format.
func IsV1Encrypted(v string) bool {
	return strings.HasPrefix(v, v1EncPrefix)
}

// ResolveV1Secret locates the active LLStack v1 JWT secret with explicit CLI flags taking
// precedence over environment variables and on-disk fallbacks:
// 1) --secret; 2) --secret-file; 3) LLSTACK_JWT_SECRET env; 4) LLSTACK_JWT_SECRET_FILE env;
// 5) <sourceDBDir>/.llstack_jwt_secret; 6) /opt/llstack/.llstack_jwt_secret.
// Never fabricates a fallback secret.
func ResolveV1Secret(sourceDBPath, explicitSecret, explicitSecretFile string) (secret, source string, err error) {
	if s := strings.TrimSpace(explicitSecret); s != "" {
		return s, "flag:--secret", nil
	}
	if p := strings.TrimSpace(explicitSecretFile); p != "" {
		val, readErr := readSecretFileSafe(p)
		if readErr != nil {
			return "", "", fmt.Errorf("read flag:--secret-file (%s): %w", p, readErr)
		}
		if val == "" {
			return "", "", fmt.Errorf("flag:--secret-file (%s) is empty", p)
		}
		return val, "flag:--secret-file:" + p, nil
	}
	if s := strings.TrimSpace(os.Getenv("LLSTACK_JWT_SECRET")); s != "" {
		return s, "env:LLSTACK_JWT_SECRET", nil
	}
	if p := strings.TrimSpace(os.Getenv("LLSTACK_JWT_SECRET_FILE")); p != "" {
		val, readErr := readSecretFileSafe(p)
		if readErr != nil {
			return "", "", fmt.Errorf("read env:LLSTACK_JWT_SECRET_FILE (%s): %w", p, readErr)
		}
		if val == "" {
			return "", "", fmt.Errorf("env:LLSTACK_JWT_SECRET_FILE (%s) is empty", p)
		}
		return val, "env:LLSTACK_JWT_SECRET_FILE:" + p, nil
	}

	var fallbacks []struct {
		label string
		path  string
	}
	if sourceDBPath != "" {
		fallbacks = append(fallbacks, struct{ label, path string }{
			"db-dir:.llstack_jwt_secret",
			filepath.Join(filepath.Dir(sourceDBPath), ".llstack_jwt_secret"),
		})
	}
	fallbacks = append(fallbacks, struct{ label, path string }{
		"legacy:/opt/llstack/.llstack_jwt_secret",
		"/opt/llstack/.llstack_jwt_secret",
	})

	for _, c := range fallbacks {
		val, readErr := readSecretFileSafe(c.path)
		if readErr == nil && val != "" {
			return val, c.label + ":" + c.path, nil
		}
	}
	return "", "", ErrMissingV1Secret
}

// readSecretFileSafe reads a regular non-symlink secret file safely using os.OpenRoot + f.Stat()
// to avoid Lstat-then-open symlink TOCTOU races.
func readSecretFileSafe(path string) (string, error) {
	clean := filepath.Clean(path)
	dir := filepath.Dir(clean)
	base := filepath.Base(clean)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", err
	}
	defer root.Close()

	lfi, err := root.Lstat(base)
	if err != nil {
		return "", err
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
		return "", fmt.Errorf("refusing symlink or non-regular secret file %s", path)
	}
	f, err := root.Open(base)
	if err != nil {
		return "", err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("refusing non-regular secret file %s", path)
	}
	if fi.Size() > 4096 {
		return "", fmt.Errorf("secret file %s exceeds 4096 bytes", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil {
		return "", err
	}
	defer clear(b)
	if len(b) > 4096 {
		return "", fmt.Errorf("secret file %s exceeds 4096 bytes", path)
	}
	return strings.TrimSpace(string(b)), nil
}

// DecryptV1Bytes decrypts a LLStack v1 "enc:" value into a mutable byte slice using SHA256(secret)
// as AES-256-GCM key, explicitly reordering PyCryptodome wire format (nonce[12] || tag[16] || ciphertext)
// into Go cipher.AEAD.Open format (ciphertext || tag[16]). Callers should clear() the returned slice.
func DecryptV1Bytes(secret, value string) ([]byte, error) {
	if !IsV1Encrypted(value) {
		return []byte(value), nil
	}
	if strings.TrimSpace(secret) == "" {
		return nil, ErrMissingV1Secret
	}

	b64 := strings.TrimPrefix(value, v1EncPrefix)
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid base64: %v", ErrDecryptFailed, err)
	}
	defer clear(raw)
	if len(raw) < gcmNonceLen+gcmTagLen {
		return nil, fmt.Errorf("%w: truncated payload (%d bytes)", ErrDecryptFailed, len(raw))
	}

	nonce := raw[:gcmNonceLen]
	tag := raw[gcmNonceLen : gcmNonceLen+gcmTagLen]
	ciphertext := raw[gcmNonceLen+gcmTagLen:]

	// Reorder: PyCryptodome [nonce|tag|ciphertext] -> Go AEAD [ciphertext|tag].
	goInput := make([]byte, len(ciphertext)+gcmTagLen)
	defer clear(goInput)
	copy(goInput, ciphertext)
	copy(goInput[len(ciphertext):], tag)

	key := sha256.Sum256([]byte(secret))
	defer clear(key[:])

	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("aes init: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm init: %w", err)
	}
	plain, err := aead.Open(nil, nonce, goInput, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDecryptFailed, err)
	}
	return plain, nil
}

// DecryptV1 decrypts a LLStack v1 "enc:" value and returns the plaintext string.
func DecryptV1(secret, value string) (string, error) {
	b, err := DecryptV1Bytes(secret, value)
	if err != nil {
		return "", err
	}
	s := string(b)
	clear(b)
	return s, nil
}

// EncryptV1Format produces a byte-exact PyCryptodome-compatible "enc:" value
// ("enc:" + base64(nonce[12] || tag[16] || ciphertext)) for tests and fixtures.
func EncryptV1Format(secret, plaintext string) (string, error) {
	if strings.TrimSpace(secret) == "" {
		return "", ErrMissingV1Secret
	}
	key := sha256.Sum256([]byte(secret))
	defer clear(key[:])

	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcmNonceLen)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nil, nonce, []byte(plaintext), nil)
	ctLen := len(sealed) - gcmTagLen
	ciphertext := sealed[:ctLen]
	tag := sealed[ctLen:]

	wire := make([]byte, 0, gcmNonceLen+gcmTagLen+ctLen)
	wire = append(wire, nonce...)
	wire = append(wire, tag...)
	wire = append(wire, ciphertext...)
	return v1EncPrefix + base64.StdEncoding.EncodeToString(wire), nil
}
