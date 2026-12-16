package ols

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestM63VhostRenderGovernanceProxyAndTemplateInjectionGuards(t *testing.T) {
	v := Vhost{
		SiteID:          "demo",
		Domain:          "demo.example.com",
		Aliases:         []string{"www.demo.example.com"},
		PHPVersion:      "8.5",
		IndexFiles:      []string{"index.php", "index.html"},
		DocRootRel:      "public",
		MaintenanceMode: true,
		TLSRedirect:     true,
		Redirects: []RedirectRule{
			{SourcePath: "/old", TargetURL: "https://demo.example.com/new", StatusCode: 301, PreserveQuery: true},
		},
		DirAuth: []DirAuthRule{
			{Name: "auth_demo_1", PathPrefix: "/admin", Realm: "Admin Area", UserDBPath: "/srv/llstack/sites/demo/auth/" + DirAuthFilename("/admin")},
		},
		IPRules: []IPRule{
			{Mode: "deny", CIDR: "203.0.113.0/24"},
		},
		ErrorPages: []ErrorPage{
			{StatusCode: 404, TargetPath: "/404.html"},
		},
		GenericProxies: []GenericProxy{
			{
				Name:         "api_backend",
				PathPrefix:   "/api",
				UpstreamAddr: "127.0.0.1:4000",
				WebSocket:    true,
				ExtraHeaders: []ProxyHeader{{Name: "X-Custom-Mode", Value: "prod"}},
			},
		},
	}

	arts, err := RenderVhost("/srv/llstack/sites", "/etc/llstack/certs", v)
	if err != nil {
		t.Fatalf("RenderVhost failed: %v", err)
	}
	vh := string(arts[1].Content)
	for _, must := range []string{
		"docRoot                   /srv/llstack/sites/demo/home/public/",
		"RewriteCond %{REQUEST_URI} !^/\\.well-known/acme-challenge/",
		"RewriteRule ^ - [R=503,L]",
		"RewriteRule ^/old$ https://demo.example.com/new [R=301,L,QSA]",
		"location              /srv/llstack/sites/demo/auth/" + DirAuthFilename("/admin"),
		"context exp:^/admin(/.*)?$",
		"location                $DOC_ROOT$0",
		"deny                    203.0.113.0/24",
		"errorpage 404",
		"address                 127.0.0.1:4000",
		"set X-Custom-Mode prod",
		"vhWebsocket api_backend_ws",
	} {
		if !strings.Contains(vh, must) {
			t.Fatalf("rendered vhconf missing %q:\n%s", must, vh)
		}
	}

	// Negative tests: template injection / CRLF / non-loopback proxy / doc_root traversal / javascript: redirect
	badCases := []struct {
		name string
		mod  func(*Vhost)
	}{
		{"doc_root_traversal", func(x *Vhost) { x.DocRootRel = "../etc" }},
		{"redirect_js", func(x *Vhost) { x.Redirects = []RedirectRule{{SourcePath: "/x", TargetURL: "javascript:alert(1)", StatusCode: 301}} }},
		{"redirect_heredoc_break", func(x *Vhost) { x.Redirects = []RedirectRule{{SourcePath: "/x", TargetURL: "https://a.test/END_rules", StatusCode: 301}} }},
		{"proxy_non_loopback", func(x *Vhost) { x.GenericProxies = []GenericProxy{{Name: "p1", PathPrefix: "/p", UpstreamAddr: "10.0.0.5:8080"}} }},
		{"proxy_header_crlf", func(x *Vhost) {
			x.GenericProxies = []GenericProxy{{Name: "p1", PathPrefix: "/p", UpstreamAddr: "127.0.0.1:4001", ExtraHeaders: []ProxyHeader{{Name: "X-A", Value: "1\r\nEvil: 2"}}}}
		}},
		{"proxy_header_brace", func(x *Vhost) {
			x.GenericProxies = []GenericProxy{{Name: "p1", PathPrefix: "/p", UpstreamAddr: "127.0.0.1:4001", ExtraHeaders: []ProxyHeader{{Name: "X-A", Value: "1 } evil"}}}}
		}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			clone := v
			tc.mod(&clone)
			if _, err := RenderVhost("/srv/llstack/sites", "/etc/llstack/certs", clone); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestHTTPProberAllowsMaintenance503AndUpstream502(t *testing.T) {
	s503 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer s503.Close()
	addr503 := strings.TrimPrefix(s503.URL, "http://")

	prober := &HTTPProber{}
	if err := prober.Probe(context.Background(), ProbeSpec{Addr: addr503, Host: "demo.test"}); err == nil {
		t.Fatal("normal probe should reject 503")
	}
	if err := prober.Probe(context.Background(), ProbeSpec{Addr: addr503, Host: "demo.test", AllowMaintenance503: true}); err != nil {
		t.Fatalf("maintenance probe should accept 503, got: %v", err)
	}

	s502 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer s502.Close()
	addr502 := strings.TrimPrefix(s502.URL, "http://")
	if err := prober.Probe(context.Background(), ProbeSpec{Addr: addr502, Host: "demo.test", SkipUpstream502: true}); err != nil {
		t.Fatalf("proxy probe should accept 502 when upstream stopped, got: %v", err)
	}
}
