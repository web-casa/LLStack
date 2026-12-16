// Package crypto, geri okunması gereken secret'lar için encrypted-at-rest
// sağlar (ARCHITECTURE §4.2): XChaCha20-Poly1305 (AEAD).
//
// Master key, metadata DB'de ASLA bulunmaz; kurulumda üretilen 32 baytlık
// dosyadan yüklenir (0600).
package crypto

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
)

// KeySize, XChaCha20-Poly1305 anahtar boyutu.
const KeySize = chacha20poly1305.KeySize

const settingEncPrefix = "enc2:"

// Cipher, AEAD şifreleme aracı.
type Cipher struct {
	aead interface {
		Seal(dst, nonce, plaintext, additionalData []byte) []byte
		Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
		NonceSize() int
	}
	nonceSize int
}

// LoadKey loads the 32-byte master key file, rejecting symlinks and group/world-accessible
// permissions (must be 0600 or stricter on Unix).
func LoadKey(path string) (*Cipher, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("master key okunamadı %s: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("master key must be a regular file: %s", path)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("master key %s has insecure permissions %04o (must be 0600)", path, fi.Mode().Perm())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("master key okunamadı %s: %w", path, err)
	}
	if len(b) != KeySize {
		return nil, fmt.Errorf("master key boyutu hatalı: %d (beklenen %d)", len(b), KeySize)
	}
	return New(b)
}

// New, 32 baytlık anahtardan Cipher oluşturur.
func New(key []byte) (*Cipher, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	return &Cipher{aead: aead, nonceSize: aead.NonceSize()}, nil
}

// GenerateKey, yeni anahtar üretir (kurulum için).
func GenerateKey() ([]byte, error) {
	key := make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return key, nil
}

// Encrypt, düz metni şifreler: base64(nonce || ciphertext).
func (c *Cipher) Encrypt(plain []byte) (string, error) {
	nonce := make([]byte, c.nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := c.aead.Seal(nil, nonce, plain, nil)
	out := append(nonce, sealed...)
	return base64.StdEncoding.EncodeToString(out), nil
}

// Decrypt, Encrypt çıktısını çözer.
func (c *Cipher) Decrypt(encoded string) ([]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, errors.New("şifreli veri çözümlenemedi")
	}
	if len(decoded) <= c.nonceSize {
		return nil, errors.New("geçersiz ciphertext")
	}
	nonce := decoded[:c.nonceSize]
	ciphertext := decoded[c.nonceSize:]
	return c.aead.Open(nil, nonce, ciphertext, nil)
}

// EncryptSetting encrypts a secret string for settings storage with an "enc2:" prefix.
func (c *Cipher) EncryptSetting(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	if c == nil {
		return "", errors.New("cipher not initialized")
	}
	enc, err := c.Encrypt([]byte(plain))
	if err != nil {
		return "", err
	}
	return settingEncPrefix + enc, nil
}

// DecryptSetting decrypts an "enc2:" setting value; legacy plaintext values are returned as-is
// so existing installs upgrade seamlessly until re-saved or migrated.
func (c *Cipher) DecryptSetting(stored string) (string, error) {
	if stored == "" {
		return "", nil
	}
	if !strings.HasPrefix(stored, settingEncPrefix) {
		return stored, nil
	}
	if c == nil {
		return "", errors.New("cipher not initialized")
	}
	plain, err := c.Decrypt(strings.TrimPrefix(stored, settingEncPrefix))
	if err != nil {
		return "", err
	}
	return string(plain), nil
}
