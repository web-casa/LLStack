// Package config loads and validates LLStack Panel configuration.
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config holds the full LLStack Panel configuration.
type Config struct {
	Listen   Listen       `yaml:"listen"`
	SFTP     SFTPConfig   `yaml:"sftp"`
	SSL      SSLConfig    `yaml:"ssl"`
	Backup   BackupConfig `yaml:"backup"`
	Database Database     `yaml:"database"`
	MariaDB  MariaDB      `yaml:"mariadb"`
	Postgres Postgres     `yaml:"postgres"`
	Log      Log          `yaml:"log"`
	Paths    Paths        `yaml:"paths"`
}

// SSLConfig configures ACME certificate issuance (Let's Encrypt production by default,
// or private ACME CAs such as StepCA / Pebble via HTTPS directory URL + root-owned CA bundle).
type SSLConfig struct {
	ACMEDirectoryURL string `yaml:"acme_directory_url"`
	ACMECABundle     string `yaml:"acme_ca_bundle"`
	ACMEWebroot      string `yaml:"acme_webroot"`
}

// BackupConfig configures backup rehearsal safety limits so large WordPress/WooCommerce
// sites can adjust L1 verification thresholds without recompiling.
type BackupConfig struct {
	RehearsalMaxPlainGB int `yaml:"rehearsal_max_plain_gb"`
	RehearsalMaxFiles   int `yaml:"rehearsal_max_files"`
	RehearsalTimeoutSec int `yaml:"rehearsal_timeout_sec"`
}

// SFTPConfig configures the standalone pure-Go SFTP daemon (never modifies host sshd).
type SFTPConfig struct {
	Enabled     bool   `yaml:"enabled"`
	Address     string `yaml:"address"`
	HostKeyPath string `yaml:"host_key_path"`
}

// Postgres configures optional PostgreSQL 16-19 management connection.
type Postgres struct {
	DSN      string `yaml:"dsn"`
	Host     string `yaml:"host"`
	Port     int    `yaml:"port"`
	User     string `yaml:"user"`
	Password string `yaml:"password"`
}

// MariaDB, site DB'leri için yönetim bağlantısı (unix socket).
type MariaDB struct {
	Socket   string `yaml:"socket"`
	User     string `yaml:"user"`
	Password string `yaml:"password"`
}

// Listen configures the panel API listener.
type Listen struct {
	// Address: "127.0.0.1:8080" or "unix:/run/llstack/panel.sock"
	Address string `yaml:"address"`
	// Mode: "private" (default) or "public".
	Mode string `yaml:"mode"`
	// TrustedProxies lists proxy IPs/CIDRs permitted to supply X-Forwarded-For / X-Forwarded-Proto.
	TrustedProxies []string `yaml:"trusted_proxies"`
	// TLSTerminated forces Secure session cookies when TLS terminates upstream.
	TLSTerminated bool `yaml:"tls_terminated"`
}

// Database, SQLite metadata ayarları.
type Database struct {
	Path string `yaml:"path"`
}

// Log, slog yapılandırması.
type Log struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"`
}

// Paths, panelin yönettiği dizinler (ARCHITECTURE §7.1).
type Paths struct {
	DataDir   string `yaml:"data_dir"`
	SitesRoot string `yaml:"sites_root"`
	BackupDir string `yaml:"backup_dir"`
	TrashDir  string `yaml:"trash_dir"`
}

// Default returns safe defaults (loopback-only listener).
func Default() *Config {
	return &Config{
		Listen: Listen{
			Address:        "127.0.0.1:8080",
			Mode:           "private",
			TrustedProxies: []string{"127.0.0.1/32", "::1/128"},
		},
		SFTP: SFTPConfig{
			Enabled:     true,
			Address:     "0.0.0.0:2222",
			HostKeyPath: "/var/lib/llstack/sftp_host_ed25519_key",
		},
		SSL: SSLConfig{
			ACMEWebroot: "/srv/llstack/acme",
		},
		Backup: BackupConfig{
			RehearsalMaxPlainGB: 16,
			RehearsalMaxFiles:   500000,
			RehearsalTimeoutSec: 600,
		},
		Database: Database{Path: "/var/lib/llstack/llstack.db"},
		MariaDB:  MariaDB{Socket: "/var/lib/mysql/mysql.sock", User: "llstack"},
		Postgres: Postgres{Host: "/run/postgresql", Port: 5432, User: "postgres"},
		Log:      Log{Level: "info", Format: "json"},
		Paths: Paths{
			DataDir:   "/var/lib/llstack",
			SitesRoot: "/srv/llstack/sites",
			BackupDir: "/srv/llstack/backups",
			TrashDir:  "/var/lib/llstack/trash",
		},
	}
}

// Load overlays the YAML file at path on top of Default().
// If path is empty, /etc/llstack/llstack.yaml is used; missing file falls back to defaults.
func Load(path string) (*Config, error) {
	cfg := Default()
	if path == "" {
		path = "/etc/llstack/llstack.yaml"
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if err := cfg.Validate(); err != nil {
				return nil, err
			}
			return cfg, nil
		}
		return nil, fmt.Errorf("config okunamadı %s: %w", path, err)
	}
	if err := yaml.Unmarshal(b, cfg); err != nil {
		return nil, fmt.Errorf("config parse hatası %s: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Validate, değerlerin izin verilen kümede olduğunu denetler.
func (c *Config) Validate() error {
	switch c.Listen.Mode {
	case "private", "public":
	default:
		return fmt.Errorf("listen.mode geçersiz: %q (private|public)", c.Listen.Mode)
	}
	switch c.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("log.level geçersiz: %q", c.Log.Level)
	}
	switch c.Log.Format {
	case "json", "text":
	default:
		return fmt.Errorf("log.format geçersiz: %q", c.Log.Format)
	}
	if c.Database.Path == "" {
		return errors.New("database.path must not be empty")
	}
	if c.Backup.RehearsalMaxPlainGB < 1 || c.Backup.RehearsalMaxPlainGB > 256 {
		return fmt.Errorf("backup.rehearsal_max_plain_gb out of range (1..256): %d", c.Backup.RehearsalMaxPlainGB)
	}
	if c.Backup.RehearsalMaxFiles < 1000 || c.Backup.RehearsalMaxFiles > 5000000 {
		return fmt.Errorf("backup.rehearsal_max_files out of range (1000..5000000): %d", c.Backup.RehearsalMaxFiles)
	}
	if c.Backup.RehearsalTimeoutSec < 30 || c.Backup.RehearsalTimeoutSec > 3600 {
		return fmt.Errorf("backup.rehearsal_timeout_sec out of range (30..3600): %d", c.Backup.RehearsalTimeoutSec)
	}
	if err := validateSSLConfig(c.SSL); err != nil {
		return err
	}
	for _, tp := range c.Listen.TrustedProxies {
		s := strings.TrimSpace(tp)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			if _, err := netip.ParsePrefix(s); err != nil {
				return fmt.Errorf("listen.trusted_proxies invalid CIDR %q: %w", s, err)
			}
		} else if _, err := netip.ParseAddr(s); err != nil {
			return fmt.Errorf("listen.trusted_proxies invalid IP %q: %w", s, err)
		}
	}
	return nil
}

func validateSSLConfig(sslCfg SSLConfig) error {
	if raw := strings.TrimSpace(sslCfg.ACMEDirectoryURL); raw != "" {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return fmt.Errorf("ssl.acme_directory_url must be a valid https:// URL: %q", raw)
		}
	}
	if wr := strings.TrimSpace(sslCfg.ACMEWebroot); wr != "" {
		if !filepath.IsAbs(wr) || strings.Contains(wr, "..") || strings.ContainsAny(wr, " \t\r\n\x00;\"'") {
			return fmt.Errorf("ssl.acme_webroot must be a clean absolute path: %q", wr)
		}
	}
	if ca := strings.TrimSpace(sslCfg.ACMECABundle); ca != "" {
		if err := validateRootOwnedCABundle(ca); err != nil {
			return fmt.Errorf("ssl.acme_ca_bundle: %w", err)
		}
	}
	return nil
}
