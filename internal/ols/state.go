// Package ols, OLS desired-state modelini, vhost renderer'ını ve güvenli
// apply pipeline'ını uygular (ARCHITECTURE §5.1).
//
// İlke: Source of truth SQLite desired state'tir; OLS config dosyaları
// yalnızca bu paketin ürettiği çıktıdır. Hiçbir değişiklik doğrulanmadan
// uygulanmaz ve her başarısızlık otomatik rollback ile geri alınır.
package ols

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
)

// DefaultACMEWebroot is the dedicated least-privilege HTTP-01 ACME challenge root
// (0755 llstack:llstack, SELinux llstack_acme_t) separated from 0750 /var/lib/llstack.
const DefaultACMEWebroot = "/srv/llstack/acme"

// Vhost, bir sitenin OLS vhost istek hâli (desired state).
type Vhost struct {
	SiteID      string
	Domain      string
	Aliases     []string
	PHPVersion  string
	IndexFiles  []string
	TLSRedirect bool
	EnableGzip  bool
	WAF         bool
	SSL         *SSLConfig
	ProxyApps   []ProxyApp
	ACMEWebroot string
}

type ProxyApp struct {
	Name string
	Port int
	Path string
}

// SSLConfig, vhost için TLS yapılandırması.
type SSLConfig struct {
	CertPath string
	KeyPath  string
}

// SupportedPHP defines the supported REMI/OLS PHP versions (8.5 default recommended; 8.0 kept as EOL).
var SupportedPHP = map[string]bool{"8.0": true, "8.1": true, "8.2": true, "8.3": true, "8.4": true, "8.5": true, "8.6": true}

var (
	reSiteID     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	// RE2 lookahead desteklemez; toplam uzunluk (253) Validate içinde ayrıca
	// denetlenir. Kurallar: en az bir nokta (FQDN zorunlu), ara etiketler
	// 1..63, son etiket (TLD) 2..63 karakter.
	reDomain     = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\.[a-z0-9]{2}([a-z0-9-]{0,60}[a-z0-9])?$`)
	reIndexFmt   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
	reProxyName  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,31}$`)
	reProxyPath  = regexp.MustCompile(`^/[a-zA-Z0-9/_.-]{0,127}$`)
)

// maxDomainLen, DNS'e uygun toplam domain uzunluğu (noktalar dahil).
const maxDomainLen = 253

const (
	maxAliases    = 50
	maxIndexFiles = 20
)

// ValidateDomain, tek bir domain'in kurallara uygunluğunu denetler
// (FQDN zorunlu, TLD >= 2, toplam <= 253).
func ValidateDomain(d string) error {
	if len(d) > maxDomainLen || !reDomain.MatchString(d) {
		return fmt.Errorf("domain geçersiz: %q", d)
	}
	return nil
}

// Validate, desired state'i sıkı kurallarla denetler.
// Docroot/log dizinleri kullanıcıdan ALINMAZ — renderer bunları
// siteID'den türetir; böylece docroot'a müdahale imkânsızdır.
func (v *Vhost) Validate(sitesRoot, certsRoot string) error {
	if !reSiteID.MatchString(v.SiteID) {
		return fmt.Errorf("site kimliği geçersiz: %q", v.SiteID)
	}
	if err := ValidateDomain(v.Domain); err != nil {
		return err
	}
	if len(v.Aliases) > maxAliases {
		return fmt.Errorf("alias sayısı %d'yi aşamaz", maxAliases)
	}
	seen := map[string]bool{v.Domain: true}
	for _, a := range v.Aliases {
		if len(a) > maxDomainLen || !reDomain.MatchString(a) {
			return fmt.Errorf("alias geçersiz: %q", a)
		}
		if seen[a] {
			return fmt.Errorf("yinelenen domain/alias: %q", a)
		}
		seen[a] = true
	}
	if !SupportedPHP[v.PHPVersion] {
		return fmt.Errorf("desteklenmeyen PHP sürümü: %q", v.PHPVersion)
	}
	if len(v.IndexFiles) == 0 || len(v.IndexFiles) > maxIndexFiles {
		return fmt.Errorf("index dosyası sayısı 1..%d olmalı", maxIndexFiles)
	}
	for _, f := range v.IndexFiles {
		if !reIndexFmt.MatchString(f) {
			return fmt.Errorf("index dosyası geçersiz: %q", f)
		}
	}
	if v.SSL != nil {
		for _, p := range []string{v.SSL.CertPath, v.SSL.KeyPath} {
			if err := validateCertPath(certsRoot, p); err != nil {
				return err
			}
		}
	}
	for _, app := range v.ProxyApps {
		if !reProxyName.MatchString(app.Name) {
			return fmt.Errorf("proxy app adı geçersiz: %q", app.Name)
		}
		if !reProxyPath.MatchString(app.Path) || strings.Contains(app.Path, "..") {
			return fmt.Errorf("proxy app yolu geçersiz: %q", app.Path)
		}
		if app.Port < 1024 || app.Port > 65535 {
			return fmt.Errorf("proxy app portu aralık dışı (1024..65535): %d", app.Port)
		}
	}
	if v.ACMEWebroot != "" {
		if !path.IsAbs(v.ACMEWebroot) || strings.Contains(v.ACMEWebroot, "..") || strings.ContainsAny(v.ACMEWebroot, " \t\r\n\x00;\"'") {
			return fmt.Errorf("invalid ACME webroot path: %q", v.ACMEWebroot)
		}
	}
	return nil
}

// validateCertPath, sertifika yollarının yönetilen cert deposunda kaldığını
// ve beklenen dosya adlarına sahip olduğunu doğrular.
func validateCertPath(certsRoot, p string) error {
	if !path.IsAbs(p) {
		return errors.New("sertifika yolu mutlak olmalı")
	}
	clean := path.Clean(p)
	rootClean := path.Clean(certsRoot)
	if clean == rootClean || !strings.HasPrefix(clean, rootClean+"/") {
		return fmt.Errorf("sertifika yolu %s altında olmalı", certsRoot)
	}
	switch path.Base(clean) {
	case "fullchain.pem", "privkey.pem", "cert.pem":
	default:
		return fmt.Errorf("sertifika dosyası beklenmeyen ad: %q", path.Base(clean))
	}
	return nil
}
