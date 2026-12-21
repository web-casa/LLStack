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
	"net"
	"net/netip"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// DefaultACMEWebroot is the dedicated least-privilege HTTP-01 ACME challenge root
// (0755 llstack:llstack, SELinux llstack_acme_t) separated from 0750 /var/lib/llstack.
const DefaultACMEWebroot = "/srv/llstack/acme"

// Vhost, bir sitenin OLS vhost istek hâli (desired state).
type Vhost struct {
	SiteID                    string
	Domain                    string
	Aliases                   []string
	PHPVersion                string
	IndexFiles                []string
	TLSRedirect               bool
	EnableGzip                bool
	EnableZstd                bool
	WAF                       bool
	ModSecRespBodyLimit       int
	ModSecRespBodyLimitAction string // "", "Reject", or "ProcessPartial"
	SSL                       *SSLConfig
	ProxyApps                 []ProxyApp
	ACMEWebroot               string
	DocRootRel                string
	MaintenanceMode           bool
	Suspended                 bool
	Redirects                 []RedirectRule
	DirAuth                   []DirAuthRule
	IPRules                   []IPRule
	ErrorPages                []ErrorPage
	GenericProxies            []GenericProxy
}

type RedirectRule struct {
	SourcePath    string
	TargetURL     string
	StatusCode    int
	PreserveQuery bool
}

type DirAuthRule struct {
	Name       string
	PathPrefix string
	Realm      string
	UserDBPath string
}

type IPRule struct {
	Mode string // "allow" or "deny"
	CIDR string
}

type ErrorPage struct {
	StatusCode int
	TargetPath string
}

// MaxLoadBalancerSlots matches upstream LiteHTTPD/OLS loadbalancer worker slot limit.
const MaxLoadBalancerSlots = 32

// MaxProxyBackends caps the number of backends configured on one GenericProxy.
const MaxProxyBackends = 8

// MinModSecRespBodyLimit and MaxModSecRespBodyLimit bound optional SecResponseBodyLimit overrides.
const (
	MinModSecRespBodyLimit = 65536
	MaxModSecRespBodyLimit = 104857600
)

// ProxyBackend represents a single upstream target inside a GenericProxy pool.
type ProxyBackend struct {
	Addr    string `json:"addr"`
	Weight  int    `json:"weight"`
	Enabled bool   `json:"enabled"`
}

// ValidProxyProfiles enumerates supported GenericProxy application presets.
var ValidProxyProfiles = map[string]bool{
	"custom":       true,
	"webapp":       true,
	"api":          true,
	"nextjs":       true,
	"ai-chat":      true,
	"ai-inference": true,
	"websocket":    true,
	"mcp":          true,
	"spa":          true,
}

type GenericProxy struct {
	Name         string
	PathPrefix   string
	UpstreamAddr string
	WebSocket    bool
	ExtraHeaders []ProxyHeader
	Profile      string
	Streaming    bool
	InitTimeout  int
	StripPrefix  bool
	Backends     []ProxyBackend
}

// ApplyProxyProfileDefaults applies profile-driven defaults without overwriting
// an explicitly configured InitTimeout (non-zero).
func ApplyProxyProfileDefaults(gp *GenericProxy) {
	if gp == nil {
		return
	}
	if gp.Profile == "" {
		gp.Profile = "custom"
	}
	switch gp.Profile {
	case "ai-chat", "ai-inference", "mcp":
		gp.Streaming = true
		if gp.InitTimeout == 0 {
			gp.InitTimeout = 300
		}
	case "websocket":
		gp.WebSocket = true
		if gp.InitTimeout == 0 {
			gp.InitTimeout = 60
		}
	default:
		if gp.InitTimeout == 0 {
			gp.InitTimeout = 60
		}
	}
}

// EffectiveProxyBackends returns active backends for gp.
// When Backends is empty it falls back to UpstreamAddr with weight 1 and enabled=true;
// otherwise only backends with Enabled == true are returned.
func EffectiveProxyBackends(gp GenericProxy) []ProxyBackend {
	if len(gp.Backends) == 0 {
		if strings.TrimSpace(gp.UpstreamAddr) == "" {
			return nil
		}
		return []ProxyBackend{{
			Addr:    gp.UpstreamAddr,
			Weight:  1,
			Enabled: true,
		}}
	}
	out := make([]ProxyBackend, 0, len(gp.Backends))
	for _, b := range gp.Backends {
		if b.Enabled {
			out = append(out, b)
		}
	}
	return out
}

func gcdInt(a, b int) int {
	if a < 0 {
		a = -a
	}
	if b < 0 {
		b = -b
	}
	for b != 0 {
		a, b = b, a%b
	}
	return a
}

// NormalizeLoadBalancerSlots validates weights (default 1 when 0, allowed 1..100),
// divides them by their GCD, and rejects pools exceeding MaxLoadBalancerSlots (32).
func NormalizeLoadBalancerSlots(backends []ProxyBackend) ([]int, error) {
	if len(backends) == 0 {
		return nil, errors.New("at least one enabled backend is required")
	}
	weights := make([]int, len(backends))
	g := 0
	for i, be := range backends {
		if be.Weight < 0 || be.Weight > 100 {
			return nil, fmt.Errorf("backend[%d] weight %d out of range (1..100)", i, be.Weight)
		}
		w := be.Weight
		if w == 0 {
			w = 1
		}
		weights[i] = w
		if g == 0 {
			g = w
		} else {
			g = gcdInt(g, w)
		}
	}
	if g <= 0 {
		g = 1
	}
	slots := make([]int, len(weights))
	total := 0
	for i, w := range weights {
		s := w / g
		slots[i] = s
		total += s
		if total > MaxLoadBalancerSlots {
			return nil, fmt.Errorf("loadbalancer normalized weight slots exceed %d; reduce weights or simplify ratios", MaxLoadBalancerSlots)
		}
	}
	return slots, nil
}

type ProxyHeader struct {
	Name  string
	Value string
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
	reProxyName   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,31}$`)
	reProxyPath   = regexp.MustCompile(`^/[a-zA-Z0-9/_.-]{0,127}$`)
	reDocRootRel  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9/_.-]{0,127}$`)
	reHeaderName  = regexp.MustCompile(`^[!#$%&'*+\-.^_` + "`" + `|~0-9A-Za-z]{1,64}$`)
	reRealmSafe       = regexp.MustCompile(`^[a-zA-Z0-9 _.:-]{1,64}$`)
	reHtpasswdPerPath = regexp.MustCompile(`^htpasswd_[0-9a-f]{16}$`)
	reErrorPath   = regexp.MustCompile(`^/[a-zA-Z0-9/_.-]{1,127}$`)
	reRedirSource = regexp.MustCompile(`^/[a-zA-Z0-9/_.~-]{0,127}$`)
	validErrorCodes = map[int]bool{400: true, 401: true, 403: true, 404: true, 500: true, 502: true, 503: true, 504: true}
)

// HasTemplateInjectionChars detects characters that could break out of LiteHTTPD/OLS blocks or heredocs.
func HasTemplateInjectionChars(s string) bool {
	if strings.Contains(s, "END_rules") || strings.Contains(s, "<<<") {
		return true
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '{' || r == '}' || r == ';' || r == '"' || r == '\'' || r == '\\' {
			return true
		}
	}
	return false
}

// ValidateDocRootRel validates a site-relative document root subdirectory (empty means site home/).
func ValidateDocRootRel(rel string) error {
	if rel == "" {
		return nil
	}
	if strings.HasPrefix(rel, "/") || strings.Contains(rel, "..") || !reDocRootRel.MatchString(rel) {
		return fmt.Errorf("invalid doc_root_rel: %q", rel)
	}
	return nil
}

// ValidateLoopbackUpstream ensures a proxy upstream is strictly IPv4/IPv6 loopback with valid port.
func ValidateLoopbackUpstream(addr string) (int, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return 0, fmt.Errorf("invalid upstream address %q: %w", addr, err)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.Unmap().IsLoopback() {
		return 0, fmt.Errorf("upstream address must be loopback (127.0.0.1 or ::1), got %q", host)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1024 || port > 65535 {
		return 0, fmt.Errorf("upstream port out of range (1024..65535): %q", portStr)
	}
	return port, nil
}

// ValidateExtraHeaders validates RFC 7230 header names & safe values for LiteHTTPD extraHeaders directives.
func ValidateExtraHeaders(hdrs map[string]string) ([]ProxyHeader, error) {
	if len(hdrs) > 16 {
		return nil, errors.New("at most 16 custom proxy headers allowed")
	}
	out := make([]ProxyHeader, 0, len(hdrs))
	for k, v := range hdrs {
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if !reHeaderName.MatchString(k) {
			return nil, fmt.Errorf("invalid header name: %q", k)
		}
		if len(v) == 0 || len(v) > 256 || HasTemplateInjectionChars(v) {
			return nil, fmt.Errorf("invalid header value for %q", k)
		}
		out = append(out, ProxyHeader{Name: k, Value: v})
	}
	return out, nil
}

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
	usedProxyNames := make(map[string]string, len(v.ProxyApps)+len(v.GenericProxies)*3)
	usedProxyPaths := make(map[string]string, len(v.ProxyApps)+len(v.GenericProxies))
	normProxyPath := func(p string) string {
		if p != "/" {
			return strings.TrimRight(p, "/")
		}
		return p
	}
	claimProxyName := func(name, owner string) error {
		if prev, exists := usedProxyNames[name]; exists {
			return fmt.Errorf("proxy name collision: %q used by both %s and %s", name, prev, owner)
		}
		usedProxyNames[name] = owner
		return nil
	}
	claimProxyPath := func(p, owner string) error {
		np := normProxyPath(p)
		if prev, exists := usedProxyPaths[np]; exists {
			return fmt.Errorf("proxy path collision: %q used by both %s and %s", np, prev, owner)
		}
		usedProxyPaths[np] = owner
		return nil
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
		owner := fmt.Sprintf("proxy_app %q", app.Name)
		if err := claimProxyName(app.Name, owner); err != nil {
			return err
		}
		if err := claimProxyPath(app.Path, owner); err != nil {
			return err
		}
	}
	if v.ACMEWebroot != "" {
		if !path.IsAbs(v.ACMEWebroot) || strings.Contains(v.ACMEWebroot, "..") || strings.ContainsAny(v.ACMEWebroot, " \t\r\n\x00;\"'") {
			return fmt.Errorf("invalid ACME webroot path: %q", v.ACMEWebroot)
		}
	}
	if err := ValidateDocRootRel(v.DocRootRel); err != nil {
		return err
	}
	for _, rd := range v.Redirects {
		if !reRedirSource.MatchString(rd.SourcePath) || strings.Contains(rd.SourcePath, "..") {
			return fmt.Errorf("invalid redirect source_path: %q", rd.SourcePath)
		}
		if rd.StatusCode != 301 && rd.StatusCode != 302 {
			return fmt.Errorf("invalid redirect status_code: %d", rd.StatusCode)
		}
		low := strings.ToLower(strings.TrimSpace(rd.TargetURL))
		if !(strings.HasPrefix(low, "https://") || strings.HasPrefix(low, "http://") || strings.HasPrefix(rd.TargetURL, "/")) {
			return fmt.Errorf("redirect target_url must start with https://, http://, or /: %q", rd.TargetURL)
		}
		if len(rd.TargetURL) > 512 || strings.ContainsAny(rd.TargetURL, " \t\r\n\x00\"'{};") || strings.Contains(rd.TargetURL, "END_rules") {
			return fmt.Errorf("invalid redirect target_url characters: %q", rd.TargetURL)
		}
	}
	for _, da := range v.DirAuth {
		if !reProxyName.MatchString(da.Name) {
			return fmt.Errorf("invalid dir auth name: %q", da.Name)
		}
		if !reProxyPath.MatchString(da.PathPrefix) || strings.Contains(da.PathPrefix, "..") {
			return fmt.Errorf("invalid dir auth path_prefix: %q", da.PathPrefix)
		}
		if !reRealmSafe.MatchString(da.Realm) {
			return fmt.Errorf("invalid dir auth realm: %q", da.Realm)
		}
		authDir := path.Clean(path.Join(sitesRoot, v.SiteID, "auth"))
		cleanDB := path.Clean(da.UserDBPath)
		base := path.Base(cleanDB)
		if path.Dir(cleanDB) != authDir || (base != ".htpasswd" && !reHtpasswdPerPath.MatchString(base)) {
			return fmt.Errorf("dir auth userdb must reside in site auth dir: %q", da.UserDBPath)
		}
	}
	for _, ir := range v.IPRules {
		if ir.Mode != "allow" && ir.Mode != "deny" {
			return fmt.Errorf("invalid ip rule mode: %q", ir.Mode)
		}
		if strings.Contains(ir.CIDR, "/") {
			if _, err := netip.ParsePrefix(ir.CIDR); err != nil {
				return fmt.Errorf("invalid ip rule CIDR %q: %w", ir.CIDR, err)
			}
		} else {
			if _, err := netip.ParseAddr(ir.CIDR); err != nil {
				return fmt.Errorf("invalid ip rule address %q: %w", ir.CIDR, err)
			}
		}
	}
	for _, ep := range v.ErrorPages {
		if !validErrorCodes[ep.StatusCode] {
			return fmt.Errorf("unsupported error page status_code: %d", ep.StatusCode)
		}
		if !reErrorPath.MatchString(ep.TargetPath) || strings.Contains(ep.TargetPath, "..") {
			return fmt.Errorf("invalid error page target_path: %q", ep.TargetPath)
		}
	}
	if v.ModSecRespBodyLimit != 0 && (v.ModSecRespBodyLimit < MinModSecRespBodyLimit || v.ModSecRespBodyLimit > MaxModSecRespBodyLimit) {
		return fmt.Errorf("modsec_resp_body_limit out of range (%d..%d): %d", MinModSecRespBodyLimit, MaxModSecRespBodyLimit, v.ModSecRespBodyLimit)
	}
	switch v.ModSecRespBodyLimitAction {
	case "", "Reject", "ProcessPartial":
	default:
		return fmt.Errorf("invalid modsec_resp_body_limit_action: %q", v.ModSecRespBodyLimitAction)
	}
	if v.ModSecRespBodyLimitAction != "" && v.ModSecRespBodyLimit == 0 {
		return fmt.Errorf("modsec_resp_body_limit_action requires modsec_resp_body_limit > 0")
	}
	for _, gp := range v.GenericProxies {
		if !reProxyName.MatchString(gp.Name) {
			return fmt.Errorf("invalid generic proxy name: %q", gp.Name)
		}
		if !reProxyPath.MatchString(gp.PathPrefix) || strings.Contains(gp.PathPrefix, "..") {
			return fmt.Errorf("invalid generic proxy path_prefix: %q", gp.PathPrefix)
		}
		if gp.Profile != "" && !ValidProxyProfiles[gp.Profile] {
			return fmt.Errorf("invalid generic proxy profile: %q", gp.Profile)
		}
		if gp.InitTimeout != 0 && (gp.InitTimeout < 5 || gp.InitTimeout > 600) {
			return fmt.Errorf("generic proxy %q init_timeout out of range (5..600): %d", gp.Name, gp.InitTimeout)
		}
		if len(gp.Backends) > MaxProxyBackends {
			return fmt.Errorf("generic proxy %q exceeds maximum %d backends", gp.Name, MaxProxyBackends)
		}
		owner := fmt.Sprintf("generic_proxy %q", gp.Name)
		if err := claimProxyName(gp.Name, owner); err != nil {
			return err
		}
		if err := claimProxyPath(gp.PathPrefix, owner); err != nil {
			return err
		}
		for _, be := range gp.Backends {
			if _, err := ValidateLoopbackUpstream(be.Addr); err != nil {
				return fmt.Errorf("generic proxy %q backend %q: %w", gp.Name, be.Addr, err)
			}
		}
		gpCopy := gp
		ApplyProxyProfileDefaults(&gpCopy)
		enabled := EffectiveProxyBackends(gpCopy)
		if len(enabled) == 0 {
			return fmt.Errorf("generic proxy %q requires at least one enabled backend", gp.Name)
		}
		for _, be := range enabled {
			if _, err := ValidateLoopbackUpstream(be.Addr); err != nil {
				return err
			}
		}
		if len(enabled) > 1 {
			if _, err := NormalizeLoadBalancerSlots(enabled); err != nil {
				return fmt.Errorf("generic proxy %q: %w", gp.Name, err)
			}
			for i := range enabled {
				nodeName := fmt.Sprintf("%s_b%d", gp.Name, i+1)
				if err := claimProxyName(nodeName, fmt.Sprintf("generic_proxy %q lb backend", gp.Name)); err != nil {
					return err
				}
			}
		}
		if gpCopy.WebSocket {
			wsName := gp.Name + "_ws"
			if err := claimProxyName(wsName, fmt.Sprintf("generic_proxy %q websocket", gp.Name)); err != nil {
				return err
			}
		}
		for _, h := range gp.ExtraHeaders {
			if !reHeaderName.MatchString(h.Name) || len(h.Value) == 0 || len(h.Value) > 256 || HasTemplateInjectionChars(h.Value) {
				return fmt.Errorf("invalid generic proxy header %q", h.Name)
			}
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
