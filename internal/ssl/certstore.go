// Package ssl, sertifika yaşam döngüsünü yönetir (ROADMAP W7):
// ACME/Let's Encrypt edinimi, custom sertifika kurulumu, otomatik
// yenileme ve süre izleme.
package ssl

import (
	"errors"
	"fmt"
	"os"
	"path"
)

// CertStore, panelin cert deposu: certsRoot/<domain>/{fullchain.pem, privkey.pem}
// (ARCHITECTURE §7.1 state/certs). Panel kullanıcısına aittir — priv helper
// gerekmez. Özel anahtar 0600, zincir 0644; yazımlar ATOMİKTİR (tmp+rename).
type CertStore struct {
	root string
}

// NewCertStore, CertStore oluşturur.
func NewCertStore(root string) *CertStore { return &CertStore{root: root} }

// certDir, domain için dizin yolunu döndürür.
func (c *CertStore) certDir(domain string) string { return path.Join(c.root, domain) }

// Save publishes fullchain.pem (0644) and privkey.pem (0600) as an atomic matched pair.
// On Linux, both files are staged and fsynced in a sibling 0700 directory and swapped into
// place via RENAME_EXCHANGE (single syscall, zero symlinks, zero mismatch window).
func (c *CertStore) Save(domain string, certPEM, keyPEM []byte) error {
	if err := os.MkdirAll(c.root, 0o700); err != nil {
		return fmt.Errorf("cert root: %w", err)
	}
	dir := c.certDir(domain)
	stageDir, err := os.MkdirTemp(c.root, ".stage-"+domain+"-*")
	if err != nil {
		return fmt.Errorf("cert stage dir: %w", err)
	}
	// Always remove the staging (or post-swap old) directory on return.
	defer os.RemoveAll(stageDir)
	if err := os.Chmod(stageDir, 0o700); err != nil {
		return fmt.Errorf("cert stage chmod: %w", err)
	}
	if err := writeFsyncFile(path.Join(stageDir, "fullchain.pem"), certPEM, 0o644); err != nil {
		return err
	}
	if err := writeFsyncFile(path.Join(stageDir, "privkey.pem"), keyPEM, 0o600); err != nil {
		return err
	}
	if df, err := os.Open(stageDir); err == nil {
		_ = df.Sync()
		_ = df.Close()
	}

	if err := swapDirAtomic(stageDir, dir); err == nil {
		if rf, err := os.Open(c.root); err == nil {
			_ = rf.Sync()
			_ = rf.Close()
		}
		return nil
	}

	// Fallback for filesystems without RENAME_EXCHANGE: stage both files and rollback cert if key rename fails.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("cert dizini: %w", err)
	}
	oldCert, hadOldCert := os.ReadFile(path.Join(dir, "fullchain.pem"))
	if err := atomicWrite(path.Join(dir, "fullchain.pem"), certPEM, 0o644); err != nil {
		return err
	}
	if err := atomicWrite(path.Join(dir, "privkey.pem"), keyPEM, 0o600); err != nil {
		if hadOldCert == nil {
			_ = atomicWrite(path.Join(dir, "fullchain.pem"), oldCert, 0o600)
			_ = os.Chmod(path.Join(dir, "fullchain.pem"), 0o644)
		} else if errors.Is(hadOldCert, os.ErrNotExist) {
			_ = os.Remove(path.Join(dir, "fullchain.pem"))
		}
		return err
	}
	return nil
}

func writeFsyncFile(target string, content []byte, mode os.FileMode) error {
	f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return fmt.Errorf("create %s: %w", target, err)
	}
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(content); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// Load, sertifika + anahtarı okur.
func (c *CertStore) Load(domain string) (certPEM, keyPEM []byte, err error) {
	dir := c.certDir(domain)
	certPEM, err = os.ReadFile(path.Join(dir, "fullchain.pem"))
	if err != nil {
		return nil, nil, fmt.Errorf("cert okunamadı: %w", err)
	}
	keyPEM, err = os.ReadFile(path.Join(dir, "privkey.pem"))
	if err != nil {
		return nil, nil, fmt.Errorf("key okunamadı: %w", err)
	}
	return certPEM, keyPEM, nil
}

// Remove, domain sertifikalarını siler.
func (c *CertStore) Remove(domain string) error {
	if err := os.RemoveAll(c.certDir(domain)); err != nil {
		return fmt.Errorf("cert silme: %w", err)
	}
	return nil
}

// atomicWrite, aynı dizinde tmp + rename ile atomik yazar.
func atomicWrite(target string, content []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(path.Dir(target), ".tmp-*")
	if err != nil {
		return fmt.Errorf("tmp dosya: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // rename sonrası artık yok; hata yolunda temizlik

	if _, err := tmp.Write(content); err != nil {
		tmp.Close()
		return fmt.Errorf("yazma: %w", err)
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, target); err != nil {
		return fmt.Errorf("rename: %w", err)
	}
	return nil
}
