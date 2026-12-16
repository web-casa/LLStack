// Package wordpress, tek tıkla WordPress kurulum motorudur.
// Otomatik veritabanı, kullanıcı ve yetkilendirme sağlar; resmi WordPress
// çekirdeğini indirir, çıkartır, wp-config.php dosyasını kriptografik salt'larla üretir
// ve dosya sahipliğini site kullanıcısına verir.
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

var reTablePrefix = regexp.MustCompile(`^[a-zA-Z0-9_]{1,16}$`)

// Service, WordPress kurulum ve Toolkit yönetim servisi.
type Service struct {
	st           *store.Store
	dbSvc        *db.Service
	priv         PrivCaller
	redisSvc     *redis.Service
	sitesRoot    string
	audit        *audit.Service
	vulnFeedURL  string
	httpClient   *http.Client
}

// NewService, WordPress Service oluşturur.
func NewService(st *store.Store, dbSvc *db.Service, priv PrivCaller, sitesRoot string, au *audit.Service) *Service {
	return &Service{
		st:          st,
		dbSvc:       dbSvc,
		priv:        priv,
		sitesRoot:   sitesRoot,
		audit:       au,
		vulnFeedURL: DefaultWordfenceFeedURL,
		httpClient:  &http.Client{Timeout: 60 * time.Second},
	}
}

// SetRedisService wires the per-user Valkey/Redis service for WP object-cache bridging.
func (s *Service) SetRedisService(r *redis.Service) {
	s.redisSvc = r
}

// InstallRequest, kurulum isteği parametreleri.
type InstallRequest struct {
	Language    string `json:"language"`     // "tr" | "en"
	TablePrefix string `json:"table_prefix"` // varsayılan "wp_"
}

// InstallResult, kurulum sonucu.
type InstallResult struct {
	DBName     string `json:"db_name"`
	DBUser     string `json:"db_user"`
	DBPassword string `json:"db_password"`
	HomeDir    string `json:"home_dir"`
	Language   string `json:"language"`
}

// Install, WordPress'i site home dizinine kurar.
func (s *Service) Install(ctx context.Context, siteID string, req InstallRequest) (*InstallResult, error) {
	siteRecord, err := s.st.GetSite(ctx, siteID)
	if err != nil {
		return nil, fmt.Errorf("site bilgisi alınamadı: %w", err)
	}
	if siteRecord == nil {
		return nil, fmt.Errorf("site bulunamadı: %s", siteID)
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
	if err := os.MkdirAll(docRoot, 0o750); err != nil {
		return nil, fmt.Errorf("home dizini oluşturulamadı: %w", err)
	}

	// 1. Rastgele veritabanı şifresi üret
	dbPass, err := randomString(24)
	if err != nil {
		return nil, fmt.Errorf("şifre üretilemedi: %w", err)
	}

	dbNameSuffix := "wp"
	fullDBName := siteID + "_" + dbNameSuffix
	fullDBUser := fullDBName

	// 2. MariaDB veritabanı ve kullanıcısı oluştur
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

	// 3. WordPress paketini indir ve aç
	downloadURL := "https://wordpress.org/latest.tar.gz"
	if req.Language == "tr" {
		downloadURL = "https://tr.wordpress.org/latest-tr_TR.tar.gz"
	}

	if err := s.downloadAndExtract(ctx, downloadURL, docRoot); err != nil {
		return nil, fmt.Errorf("wordpress indirilemedi/açılamadı: %w", err)
	}

	// 4. wp-config.php üret
	configContent, err := generateWpConfig(fullDBName, fullDBUser, dbPass, req.TablePrefix, req.Language)
	if err != nil {
		return nil, fmt.Errorf("wp-config üretilemedi: %w", err)
	}

	configPath := filepath.Join(docRoot, "wp-config.php")
	if err := os.WriteFile(configPath, []byte(configContent), 0o640); err != nil {
		return nil, fmt.Errorf("wp-config.php yazılamadı: %w", err)
	}

	// 5. Dosya izinlerini ve sahipliğini düzelt (chown -R www-<siteID>)
	user := "www-" + siteID
	_, _ = s.priv.Call(ctx, "site.prepare", map[string]any{
		"site": siteID,
		"user": user,
	})

	s.audit.Write(ctx, audit.Event{
		Action: "wp.install",
		Target: siteID,
		Result: "success",
		Extra: map[string]any{
			"db":       fullDBName,
			"language": req.Language,
		},
	})

	return &InstallResult{
		DBName:     fullDBName,
		DBUser:     fullDBUser,
		DBPassword: dbPass,
		HomeDir:    docRoot,
		Language:   req.Language,
	}, nil
}

// downloadAndExtract, tar.gz arşivini indirir ve 'wordpress/' kökünü kırparak targetDir'e açar.
func (s *Service) downloadAndExtract(ctx context.Context, url, targetDir string) error {
	client := &http.Client{Timeout: 5 * time.Minute}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("http %d: %s", resp.StatusCode, resp.Status)
	}

	gzr, err := gzip.NewReader(resp.Body)
	if err != nil {
		return err
	}
	defer gzr.Close()

	cleanTarget := filepath.Clean(targetDir)
	targetPrefix := cleanTarget + string(filepath.Separator)
	const (
		wpMaxEntries = 50000
		wpMaxBytes   = 512 << 20 // 512 MiB
	)
	var totalBytes int64
	entries := 0
	tr := tar.NewReader(gzr)
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		entries++
		if entries > wpMaxEntries {
			return fmt.Errorf("wordpress archive exceeds max entry count (%d)", wpMaxEntries)
		}
		if header.Typeflag == tar.TypeSymlink || header.Typeflag == tar.TypeLink {
			return fmt.Errorf("refusing symlink/hardlink in wordpress archive: %q", header.Name)
		}
		if header.Mode&0o6000 != 0 {
			return fmt.Errorf("refusing setuid/setgid entry in wordpress archive: %q", header.Name)
		}

		// WordPress archives are prefixed with 'wordpress/'.
		relPath := strings.TrimPrefix(header.Name, "wordpress/")
		if relPath == "" || relPath == "." {
			continue
		}
		if strings.ContainsRune(relPath, 0) || filepath.IsAbs(relPath) {
			return fmt.Errorf("unsafe path in wordpress archive: %q", header.Name)
		}

		destPath := filepath.Clean(filepath.Join(cleanTarget, relPath))
		if destPath != cleanTarget && !strings.HasPrefix(destPath, targetPrefix) {
			return fmt.Errorf("path traversal blocked in wordpress archive: %q", header.Name)
		}

		switch header.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(destPath, 0o755); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
				return err
			}
			f, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
			if err != nil {
				return err
			}
			n, copyErr := io.Copy(f, io.LimitReader(tr, wpMaxBytes-totalBytes+1))
			closeErr := f.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
			totalBytes += n
			if totalBytes > wpMaxBytes {
				return fmt.Errorf("wordpress archive exceeds maximum extracted size (%d)", wpMaxBytes)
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

/** Güvenlik Anahtarları ve Salt'lar */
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
