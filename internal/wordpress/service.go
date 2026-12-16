// Package wordpress implements the 1-click WordPress installer and WP Toolkit.
// It provisions an isolated MariaDB database/user, downloads and verifies the
// official WordPress archive, generates wp-config.php with cryptographic salts,
// and extracts everything through the sandboxed FilesExtractor (llstack-priv
// setuid www-<site> + os.OpenRoot) so the unprivileged panel process never
// writes directly into site home directories.
package wordpress

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/db"
	"github.com/web-casa/llstack-panel/internal/redis"
	"github.com/web-casa/llstack-panel/internal/store"
)

// PrivCaller is the narrow interface satisfied by *privclient.Client.
type PrivCaller interface {
	Call(ctx context.Context, op string, args map[string]any) (map[string]any, error)
}

// FilesExtractor extracts a validated tar stream into siteID's home directory
// (satisfied by *fm.ArchiveService, which uses llstack-priv site.tar_extract under Tier-1).
type FilesExtractor interface {
	ExtractTarStream(ctx context.Context, siteID string, r io.Reader) (int, int64, error)
}

var reTablePrefix = regexp.MustCompile(`^[a-zA-Z0-9_]{1,16}$`)

const (
	wpMaxEntries     = 50_000
	wpMaxBytes       = int64(512) << 20 // 512 MiB unpacked cap
	wpMaxDownloadLen = int64(256) << 20 // 256 MiB compressed download cap
)

// Service manages WordPress installation, Toolkit actions, and hardening.
type Service struct {
	st          *store.Store
	dbSvc       *db.Service
	priv        PrivCaller
	extractor   FilesExtractor
	redisSvc    *redis.Service
	sitesRoot   string
	audit       *audit.Service
	vulnFeedURL string
	downloadURL string // optional test override for WordPress tar.gz URL
	httpClient  *http.Client
}

// NewService constructs a WordPress Service.
func NewService(st *store.Store, dbSvc *db.Service, priv PrivCaller, sitesRoot string, au *audit.Service) *Service {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSHandshakeTimeout = 30 * time.Second
	tr.ResponseHeaderTimeout = 60 * time.Second
	return &Service{
		st:          st,
		dbSvc:       dbSvc,
		priv:        priv,
		sitesRoot:   sitesRoot,
		audit:       au,
		vulnFeedURL: DefaultWordfenceFeedURL,
		httpClient:  &http.Client{Timeout: 5 * time.Minute, Transport: tr},
	}
}

// SetRedisService wires the per-user Valkey/Redis service for WP object-cache bridging.
func (s *Service) SetRedisService(r *redis.Service) {
	s.redisSvc = r
}

// SetFilesExtractor wires the sandboxed tar extractor (fm.ArchiveService) so WordPress
// installation runs strictly via llstack-priv as the site's Linux user.
func (s *Service) SetFilesExtractor(ex FilesExtractor) {
	s.extractor = ex
}

// SetDownloadURL overrides the WordPress release tarball URL (used by tests).
func (s *Service) SetDownloadURL(u string) {
	s.downloadURL = strings.TrimSpace(u)
}

// InstallRequest holds 1-click WordPress installation parameters.
type InstallRequest struct {
	Language    string `json:"language"`     // "en" | "tr"
	TablePrefix string `json:"table_prefix"` // default "wp_"
}

// InstallResult holds 1-click WordPress installation output.
type InstallResult struct {
	DBName     string `json:"db_name"`
	DBUser     string `json:"db_user"`
	DBPassword string `json:"db_password"`
	HomeDir    string `json:"home_dir"`
	Language   string `json:"language"`
}

// Install downloads WordPress, creates its MariaDB database/user, generates wp-config.php,
// and deploys files into the site's home directory via the sandboxed FilesExtractor.
func (s *Service) Install(ctx context.Context, siteID string, req InstallRequest) (*InstallResult, error) {
	siteRecord, err := s.st.GetSite(ctx, siteID)
	if err != nil {
		return nil, fmt.Errorf("load site metadata: %w", err)
	}
	if siteRecord == nil {
		return nil, fmt.Errorf("site not found: %s", siteID)
	}

	if req.TablePrefix == "" {
		req.TablePrefix = "wp_"
	}
	if !reTablePrefix.MatchString(req.TablePrefix) {
		return nil, fmt.Errorf("invalid table_prefix %q (must match ^[a-zA-Z0-9_]{1,16}$)", req.TablePrefix)
	}
	if req.Language != "tr" {
		req.Language = "en"
	}

	docRoot := path.Join(s.sitesRoot, siteID, "home")

	// 1. Generate random database password.
	dbPass, err := randomString(24)
	if err != nil {
		return nil, fmt.Errorf("generate database password: %w", err)
	}

	dbNameSuffix := "wp"
	fullDBName := siteID + "_" + dbNameSuffix
	fullDBUser := fullDBName

	// 2. Provision MariaDB database, user, and database-scoped grants.
	if s.dbSvc != nil {
		if err := s.dbSvc.CreateDatabase(ctx, siteID, dbNameSuffix); err != nil && !strings.Contains(strings.ToLower(err.Error()), "exists") {
			return nil, fmt.Errorf("create wordpress database: %w", err)
		}
		if _, err := s.dbSvc.CreateUser(ctx, siteID, dbNameSuffix, dbPass); err != nil && !strings.Contains(strings.ToLower(err.Error()), "exists") {
			return nil, fmt.Errorf("create wordpress db user: %w", err)
		}
		if err := s.dbSvc.Grant(ctx, siteID, fullDBName, fullDBUser); err != nil {
			return nil, fmt.Errorf("grant wordpress db privileges: %w", err)
		}
	}

	// 3. Build wp-config.php content with cryptographic salts.
	configContent, err := generateWpConfig(fullDBName, fullDBUser, dbPass, req.TablePrefix, req.Language)
	if err != nil {
		return nil, fmt.Errorf("generate wp-config.php: %w", err)
	}

	// 4. Download, sanitize, strip leading wordpress/ prefix, and bundle wp-config.php into a staged tar.
	downloadURL := s.downloadURL
	if downloadURL == "" {
		downloadURL = "https://wordpress.org/latest.tar.gz"
		if req.Language == "tr" {
			downloadURL = "https://tr.wordpress.org/latest-tr_TR.tar.gz"
		}
	}
	stagedTar, err := s.downloadAndStageTar(ctx, downloadURL, configContent)
	if err != nil {
		return nil, fmt.Errorf("download and stage wordpress: %w", err)
	}
	defer func() {
		name := stagedTar.Name()
		_ = stagedTar.Close()
		_ = os.Remove(name)
	}()

	// 5. Extract sanitized tar strictly inside the site sandbox.
	if s.extractor != nil {
		if _, _, err := s.extractor.ExtractTarStream(ctx, siteID, stagedTar); err != nil {
			return nil, fmt.Errorf("extract wordpress into site sandbox: %w", err)
		}
	} else {
		if err := extractSanitizedTarLocal(stagedTar, docRoot); err != nil {
			return nil, fmt.Errorf("extract wordpress locally: %w", err)
		}
	}

	// 6. Re-apply site.prepare (permissions + SELinux restorecon) when priv helper is attached.
	if s.priv != nil {
		user := "www-" + siteID
		if _, err := s.priv.Call(ctx, "site.prepare", map[string]any{
			"site": siteID,
			"user": user,
		}); err != nil {
			return nil, fmt.Errorf("finalize site permissions: %w", err)
		}
	}

	if s.audit != nil {
		s.audit.Write(ctx, audit.Event{
			Action: "wp.install",
			Target: siteID,
			Result: "success",
			Extra: map[string]any{
				"db":       fullDBName,
				"language": req.Language,
			},
		})
	}

	return &InstallResult{
		DBName:     fullDBName,
		DBUser:     fullDBUser,
		DBPassword: dbPass,
		HomeDir:    docRoot,
		Language:   req.Language,
	}, nil
}

// downloadAndStageTar downloads a gzipped WordPress archive, enforces strict entry/size/path
// safety while stripping the top-level "wordpress/" prefix, appends wp-config.php, and returns
// a rewound 0600 temporary tar file ready for sandbox extraction.
func (s *Service) downloadAndStageTar(ctx context.Context, url, wpConfigContent string) (*os.File, error) {
	client := s.httpClient
	if client == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.TLSHandshakeTimeout = 30 * time.Second
		tr.ResponseHeaderTimeout = 60 * time.Second
		client = &http.Client{Timeout: 5 * time.Minute, Transport: tr}
	}
	var resp *http.Response
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(2 * time.Second):
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		resp, lastErr = client.Do(req)
		if lastErr == nil {
			break
		}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("http %d: %s", resp.StatusCode, resp.Status)
	}

	gzr, err := gzip.NewReader(io.LimitReader(resp.Body, wpMaxDownloadLen))
	if err != nil {
		return nil, err
	}
	defer gzr.Close()

	tmp, err := os.CreateTemp("", "llstack-wp-stage-*.tar")
	if err != nil {
		return nil, err
	}
	if err := tmp.Chmod(0o600); err != nil {
		name := tmp.Name()
		_ = tmp.Close()
		_ = os.Remove(name)
		return nil, err
	}
	cleanup := func(cause error) (*os.File, error) {
		name := tmp.Name()
		_ = tmp.Close()
		_ = os.Remove(name)
		return nil, cause
	}

	tw := tar.NewWriter(tmp)
	tr := tar.NewReader(gzr)
	var totalBytes int64
	entries := 0
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			_ = tw.Close()
			return cleanup(err)
		}
		if header.Typeflag == tar.TypeXHeader || header.Typeflag == tar.TypeXGlobalHeader ||
			header.Typeflag == tar.TypeGNULongName || header.Typeflag == tar.TypeGNULongLink {
			continue
		}
		entries++
		if entries > wpMaxEntries {
			_ = tw.Close()
			return cleanup(fmt.Errorf("wordpress archive exceeds max entry count (%d)", wpMaxEntries))
		}
		if header.Typeflag == tar.TypeSymlink || header.Typeflag == tar.TypeLink {
			_ = tw.Close()
			return cleanup(fmt.Errorf("refusing symlink/hardlink in wordpress archive: %q", header.Name))
		}
		if header.Mode&0o6000 != 0 {
			_ = tw.Close()
			return cleanup(fmt.Errorf("refusing setuid/setgid entry in wordpress archive: %q", header.Name))
		}

		// Strip leading "./" or "wordpress/" prefix safely.
		rawName := strings.TrimPrefix(header.Name, "./")
		relPath := strings.TrimPrefix(rawName, "wordpress/")
		if relPath == "" || relPath == "." || relPath == "wordpress" {
			continue
		}
		if strings.ContainsRune(relPath, 0) || strings.ContainsRune(relPath, '\\') || path.IsAbs(relPath) {
			_ = tw.Close()
			return cleanup(fmt.Errorf("unsafe path in wordpress archive: %q", header.Name))
		}
		for _, seg := range strings.Split(relPath, "/") {
			if seg == ".." {
				_ = tw.Close()
				return cleanup(fmt.Errorf("path traversal blocked in wordpress archive: %q", header.Name))
			}
		}
		cleanRel := path.Clean(relPath)
		if cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, "../") || path.IsAbs(cleanRel) {
			_ = tw.Close()
			return cleanup(fmt.Errorf("path traversal blocked in wordpress archive: %q", header.Name))
		}

		switch header.Typeflag {
		case tar.TypeDir:
			if err := tw.WriteHeader(&tar.Header{
				Name:     cleanRel + "/",
				Mode:     0o755,
				Typeflag: tar.TypeDir,
			}); err != nil {
				_ = tw.Close()
				return cleanup(err)
			}
		case tar.TypeReg, tar.TypeRegA:
			if header.Size < 0 || totalBytes+header.Size > wpMaxBytes {
				_ = tw.Close()
				return cleanup(fmt.Errorf("wordpress archive exceeds maximum extracted size (%d)", wpMaxBytes))
			}
			if err := tw.WriteHeader(&tar.Header{
				Name:     cleanRel,
				Mode:     0o644,
				Size:     header.Size,
				Typeflag: tar.TypeReg,
			}); err != nil {
				_ = tw.Close()
				return cleanup(err)
			}
			n, err := io.Copy(tw, io.LimitReader(tr, header.Size))
			if err != nil {
				_ = tw.Close()
				return cleanup(err)
			}
			if n != header.Size {
				_ = tw.Close()
				return cleanup(fmt.Errorf("truncated wordpress entry %q: got %d want %d", cleanRel, n, header.Size))
			}
			totalBytes += n
		}
	}

	// Append wp-config.php (mode 0640) into the staged tar stream.
	if err := tw.WriteHeader(&tar.Header{
		Name:     "wp-config.php",
		Mode:     0o640,
		Size:     int64(len(wpConfigContent)),
		Typeflag: tar.TypeReg,
	}); err != nil {
		_ = tw.Close()
		return cleanup(err)
	}
	if _, err := tw.Write([]byte(wpConfigContent)); err != nil {
		_ = tw.Close()
		return cleanup(err)
	}
	if err := tw.Close(); err != nil {
		return cleanup(err)
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return cleanup(err)
	}
	return tmp, nil
}

// extractSanitizedTarLocal is the local-only fallback used by unit tests without a priv extractor.
func extractSanitizedTarLocal(r io.Reader, targetDir string) error {
	if err := os.MkdirAll(targetDir, 0o750); err != nil {
		return err
	}
	cleanTarget := filepath.Clean(targetDir)
	targetPrefix := cleanTarget + string(filepath.Separator)
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		destPath := filepath.Clean(filepath.Join(cleanTarget, hdr.Name))
		if destPath != cleanTarget && !strings.HasPrefix(destPath, targetPrefix) {
			return fmt.Errorf("path traversal blocked: %q", hdr.Name)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(destPath, 0o755); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
				return err
			}
			mode := os.FileMode(hdr.Mode) & 0o755
			if mode == 0 {
				mode = 0o644
			}
			f, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(f, tr)
			closeErr := f.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
		}
	}
	return nil
}

func generateWpConfig(dbName, dbUser, dbPass, tablePrefix, lang string) (string, error) {
	salts := make([]string, 8)
	for i := 0; i < 8; i++ {
		s, err := randomString(64)
		if err != nil {
			return "", err
		}
		salts[i] = s
	}

	return fmt.Sprintf(`<?php
/**
 * WordPress configuration — generated by LLStack Panel.
 */

define('DB_NAME', '%s');
define('DB_USER', '%s');
define('DB_PASSWORD', '%s');
define('DB_HOST', 'localhost');
define('DB_CHARSET', 'utf8mb4');
define('DB_COLLATE', '');

/** Authentication Unique Keys and Salts */
define('AUTH_KEY',         '%s');
define('SECURE_AUTH_KEY',  '%s');
define('LOGGED_IN_KEY',    '%s');
define('NONCE_KEY',        '%s');
define('AUTH_SALT',        '%s');
define('SECURE_AUTH_SALT', '%s');
define('LOGGED_IN_SALT',   '%s');
define('NONCE_SALT',       '%s');

$table_prefix = '%s';

define('WP_DEBUG', false);
define('FS_METHOD', 'direct');

if ( ! defined( 'ABSPATH' ) ) {
	define( 'ABSPATH', __DIR__ . '/' );
}

require_once ABSPATH . 'wp-settings.php';
`,
		dbName, dbUser, dbPass,
		salts[0], salts[1], salts[2], salts[3],
		salts[4], salts[5], salts[6], salts[7],
		tablePrefix,
	), nil
}

func randomString(n int) (string, error) {
	bytes := make([]byte, n)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return hex.EncodeToString(bytes)[:n], nil
}
