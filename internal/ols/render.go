package ols

import (
	"bytes"
	_ "embed"
	"fmt"
	"os"
	"path"
	"regexp"
	"strings"
	"text/template"
)

// Artifact, uygulanacak tek bir config dosyası.
type Artifact struct {
	RelPath string
	Content []byte
	Mode    os.FileMode
}

//go:embed templates/vhconf.conf.tmpl
var vhconfTmpl string

//go:embed templates/main.conf.tmpl
var mainTmpl string

type renderedDirAuth struct {
	Name        string
	PathPrefix  string
	ContextExpr string
	Location    string
	Realm       string
	UserDBPath  string
}

type renderedProxyBackend struct {
	Name        string
	Addr        string
	InitTimeout int
}

type renderedGenericProxy struct {
	Name         string
	PathPrefix   string
	ContextType  string
	InitTimeout  int
	WebSocket    bool
	WSAddr       string
	ExtraHeaders []ProxyHeader
	IsLB         bool
	Backends     []renderedProxyBackend
	Workers      string
}

type vhostTemplateData struct {
	SiteID                    string
	Docroot                   string
	LogDir                    string
	CacheDir                  string
	IniPath                   string
	Domain                    string
	AliasesLine               string
	IndexFiles                string
	LSAPIName                 string
	LSAPISock                 string
	PHPBinDir                 string
	ExtUser                   string
	EnableGzip                int
	EnableZstd                bool
	TLSRedirect               bool
	WAF                       bool
	ModSecRespBodyLimit       int
	ModSecRespBodyLimitAction string
	SSL                       *SSLConfig
	ProxyApps                 []ProxyApp
	ACMEWebroot               string
	HasRewriteRules           bool
	MaintenanceMode           bool
	Suspended                 bool
	Redirects                 []RedirectRule
	StripPrefixRules          []string
	DirAuth                   []renderedDirAuth
	AllowIPs                  string
	DenyIPs                   string
	HasIPRules                bool
	ErrorPages                []ErrorPage
	GenericProxies            []renderedGenericProxy
}

// RenderVhost, desired state'ten OLS native vhost (vhconf.conf) üretir.
// Çıktı deterministiktir (zaman damgası yok) — drift karşılaştırmasını
// ve testleri kararlı kılar.
//
// NOT: Şablon içeriği OLS 1.7+ native vhost formatındadır; sürüme özgü
// direktifler ilk entegrasyon testinde gerçek OLS'ye karşı doğrulanacak
// (ARCHITECTURE §5.2 uyumluluk matrisi).
func RenderVhost(sitesRoot, certsRoot string, v Vhost) ([]Artifact, error) {
	if err := v.Validate(sitesRoot, certsRoot); err != nil {
		return nil, err
	}

	acmeWebroot := strings.TrimRight(v.ACMEWebroot, "/")
	if acmeWebroot == "" {
		acmeWebroot = DefaultACMEWebroot
	}
	phpDigits := strings.ReplaceAll(v.PHPVersion, ".", "")
	docroot := path.Join(sitesRoot, v.SiteID, "home")
	if v.DocRootRel != "" {
		docroot = path.Join(docroot, v.DocRootRel)
	}
	var allowList, denyList []string
	for _, r := range v.IPRules {
		if r.Mode == "allow" {
			allowList = append(allowList, r.CIDR)
		} else if r.Mode == "deny" {
			denyList = append(denyList, r.CIDR)
		}
	}
	hasIP := len(allowList) > 0 || len(denyList) > 0
	if hasIP && len(allowList) == 0 {
		allowList = []string{"ALL"}
	}
	dirAuthList := make([]renderedDirAuth, 0, len(v.DirAuth))
	for _, da := range v.DirAuth {
		ctxExpr := "/"
		loc := docroot + "/"
		if da.PathPrefix != "/" {
			trimmed := strings.TrimRight(da.PathPrefix, "/")
			ctxExpr = "exp:^" + regexp.QuoteMeta(trimmed) + "(/.*)?$"
			loc = "$DOC_ROOT$0"
		}
		dirAuthList = append(dirAuthList, renderedDirAuth{
			Name:        da.Name,
			PathPrefix:  da.PathPrefix,
			ContextExpr: ctxExpr,
			Location:    loc,
			Realm:       da.Realm,
			UserDBPath:  da.UserDBPath,
		})
	}
	renderedProxies := make([]renderedGenericProxy, 0, len(v.GenericProxies))
	var stripPrefixRules []string
	for _, gp := range v.GenericProxies {
		gpCopy := gp
		ApplyProxyProfileDefaults(&gpCopy)
		enabled := EffectiveProxyBackends(gpCopy)
		if len(enabled) == 0 {
			return nil, fmt.Errorf("generic proxy %q has no enabled backends", gpCopy.Name)
		}
		rgp := renderedGenericProxy{
			Name:         gpCopy.Name,
			PathPrefix:   gpCopy.PathPrefix,
			ContextType:  "proxy",
			InitTimeout:  gpCopy.InitTimeout,
			WebSocket:    gpCopy.WebSocket,
			WSAddr:       enabled[0].Addr,
			ExtraHeaders: gpCopy.ExtraHeaders,
		}
		if len(enabled) == 1 {
			rgp.Backends = []renderedProxyBackend{{
				Name:        gpCopy.Name,
				Addr:        enabled[0].Addr,
				InitTimeout: gpCopy.InitTimeout,
			}}
		} else {
			slots, err := NormalizeLoadBalancerSlots(enabled)
			if err != nil {
				return nil, fmt.Errorf("generic proxy %q: %w", gpCopy.Name, err)
			}
			rgp.IsLB = true
			rgp.ContextType = "loadbalancer"
			workers := make([]string, 0, MaxLoadBalancerSlots)
			rgp.Backends = make([]renderedProxyBackend, 0, len(enabled))
			for i, be := range enabled {
				nodeName := fmt.Sprintf("%s_b%d", gpCopy.Name, i+1)
				rgp.Backends = append(rgp.Backends, renderedProxyBackend{
					Name:        nodeName,
					Addr:        be.Addr,
					InitTimeout: gpCopy.InitTimeout,
				})
				for r := 0; r < slots[i]; r++ {
					workers = append(workers, "proxy::"+nodeName)
				}
			}
			rgp.Workers = strings.Join(workers, ",")
		}
		renderedProxies = append(renderedProxies, rgp)

		if gpCopy.StripPrefix && gpCopy.PathPrefix != "/" {
			if rule := buildStripPrefixRule(gpCopy.PathPrefix, gpCopy.Name); rule != "" {
				stripPrefixRules = append(stripPrefixRules, rule)
			}
		}
	}
	data := vhostTemplateData{
		SiteID:                    v.SiteID,
		Docroot:                   docroot,
		LogDir:                    path.Join(sitesRoot, v.SiteID, "logs"),
		CacheDir:                  path.Join(sitesRoot, v.SiteID, "lscache"),
		IniPath:                   path.Join(sitesRoot, v.SiteID, "conf", "php.ini"),
		Domain:                    v.Domain,
		AliasesLine:               strings.Join(v.Aliases, ", "),
		IndexFiles:                strings.Join(v.IndexFiles, ", "),
		LSAPIName:                 "lsphp" + phpDigits + "_" + v.SiteID,
		LSAPISock:                 "uds://run/llstack/lsphp/" + v.SiteID + "/lsphp.sock",
		PHPBinDir:                 "lsphp" + phpDigits,
		ExtUser:                   "www-" + v.SiteID,
		EnableGzip:                boolToInt(v.EnableGzip),
		EnableZstd:                v.EnableZstd,
		TLSRedirect:               v.TLSRedirect,
		WAF:                       v.WAF,
		ModSecRespBodyLimit:       v.ModSecRespBodyLimit,
		ModSecRespBodyLimitAction: v.ModSecRespBodyLimitAction,
		SSL:                       v.SSL,
		ProxyApps:                 v.ProxyApps,
		ACMEWebroot:               acmeWebroot,
		HasRewriteRules:           v.TLSRedirect || v.MaintenanceMode || v.Suspended || len(v.Redirects) > 0 || len(stripPrefixRules) > 0,
		MaintenanceMode:           v.MaintenanceMode,
		Suspended:                 v.Suspended,
		Redirects:                 v.Redirects,
		StripPrefixRules:          stripPrefixRules,
		DirAuth:                   dirAuthList,
		AllowIPs:                  strings.Join(allowList, ", "),
		DenyIPs:                   strings.Join(denyList, ", "),
		HasIPRules:                hasIP,
		ErrorPages:                v.ErrorPages,
		GenericProxies:            renderedProxies,
	}

	vhTmpl, err := template.New("vhconf").Parse(vhconfTmpl)
	if err != nil {
		return nil, fmt.Errorf("vhconf şablon hatası: %w", err)
	}
	var vhBuf bytes.Buffer
	if err := vhTmpl.Execute(&vhBuf, data); err != nil {
		return nil, fmt.Errorf("vhconf render hatası: %w", err)
	}

	mTmpl, err := template.New("main").Parse(mainTmpl)
	if err != nil {
		return nil, fmt.Errorf("main şablon hatası: %w", err)
	}
	var mBuf bytes.Buffer
	if err := mTmpl.Execute(&mBuf, data); err != nil {
		return nil, fmt.Errorf("main render hatası: %w", err)
	}

	return []Artifact{
		{RelPath: "main.conf", Content: mBuf.Bytes(), Mode: 0o644},
		{RelPath: "vhconf.conf", Content: vhBuf.Bytes(), Mode: 0o644},
	}, nil
}

func buildStripPrefixRule(pathPrefix, handler string) string {
	trimmed := strings.TrimRight(pathPrefix, "/")
	if trimmed == "" || handler == "" {
		return ""
	}
	return fmt.Sprintf("RewriteRule ^%s(?:/(.*))?$ http://%s/$1 [P,L]", regexp.QuoteMeta(trimmed), handler)
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
