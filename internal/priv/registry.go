package priv

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// SiteRegistryEntry is the root-owned trusted mapping maintained by llstack-priv
// independently of the unprivileged web panel database.
type SiteRegistryEntry struct {
	SiteID       string `json:"site_id"`
	LinuxUser    string `json:"linux_user"`
	HomeDir      string `json:"home_dir"`
	PHPVersion   string `json:"php_version,omitempty"`
	LSAPIService string `json:"lsphp_service,omitempty"`
	SliceName    string `json:"slice_name,omitempty"`
	UpdatedAt    string `json:"updated_at"`
}

type siteRegistryFile struct {
	Version int                          `json:"version"`
	Sites   map[string]SiteRegistryEntry `json:"sites"`
}

// siteRegistry stores trusted site mappings at a root-only path (0600 root:root)
// so a compromised panel process cannot spoof cross-site paths, users, or services.
type siteRegistry struct {
	mu   sync.RWMutex
	path string
	data siteRegistryFile
}

func loadSiteRegistry(p string) (*siteRegistry, error) {
	r := &siteRegistry{
		path: p,
		data: siteRegistryFile{
			Version: 1,
			Sites:   map[string]SiteRegistryEntry{},
		},
	}
	if p == "" {
		return r, nil
	}
	fi, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return nil, fmt.Errorf("lstat priv registry %s: %w", p, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("priv registry %s must be a regular file (not symlink)", p)
	}
	if os.Geteuid() == 0 && fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("priv registry %s has insecure permissions 0%o (want 0600)", p, fi.Mode().Perm())
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, fmt.Errorf("read priv registry %s: %w", p, err)
	}
	if err := json.Unmarshal(raw, &r.data); err != nil {
		return nil, fmt.Errorf("parse priv registry %s: %w", p, err)
	}
	if r.data.Sites == nil {
		r.data.Sites = map[string]SiteRegistryEntry{}
	}
	return r, nil
}

func (r *siteRegistry) Upsert(entry SiteRegistryEntry) error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if existing, ok := r.data.Sites[entry.SiteID]; ok {
		if entry.LinuxUser == "" {
			entry.LinuxUser = existing.LinuxUser
		}
		if entry.HomeDir == "" {
			entry.HomeDir = existing.HomeDir
		}
		if entry.PHPVersion == "" {
			entry.PHPVersion = existing.PHPVersion
		}
		if entry.LSAPIService == "" {
			entry.LSAPIService = existing.LSAPIService
		}
		if entry.SliceName == "" {
			entry.SliceName = existing.SliceName
		}
	}
	entry.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	r.data.Sites[entry.SiteID] = entry
	return r.saveLocked()
}

func (r *siteRegistry) Remove(siteID string) error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.data.Sites, siteID)
	return r.saveLocked()
}

func (r *siteRegistry) Get(siteID string) (SiteRegistryEntry, bool) {
	if r == nil {
		return SiteRegistryEntry{}, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.data.Sites[siteID]
	return e, ok
}

// VerifySiteBinding checks that if siteID is registered, expectedUser and
// expectedHome match the helper's root-owned mapping.
func (r *siteRegistry) VerifySiteBinding(siteID, expectedUser, expectedHome string) error {
	if r == nil {
		return nil
	}
	e, ok := r.Get(siteID)
	if !ok {
		return nil
	}
	if expectedUser != "" && e.LinuxUser != "" && e.LinuxUser != expectedUser {
		return fmt.Errorf("priv registry mismatch for site %q: user %q != registered %q", siteID, expectedUser, e.LinuxUser)
	}
	if expectedHome != "" && e.HomeDir != "" && e.HomeDir != expectedHome {
		return fmt.Errorf("priv registry mismatch for site %q: home %q != registered %q", siteID, expectedHome, e.HomeDir)
	}
	return nil
}

func (r *siteRegistry) saveLocked() error {
	if r.path == "" {
		return nil
	}
	dir := filepath.Dir(r.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir registry dir %s: %w", dir, err)
	}
	b, err := json.MarshalIndent(r.data, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	tmp, err := os.CreateTemp(dir, ".priv-registry-*.tmp")
	if err != nil {
		return fmt.Errorf("temp registry file: %w", err)
	}
	tmpName := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, r.path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}
