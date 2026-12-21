package ols

import (
	"context"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/web-casa/llstack-panel/internal/store"
)

func TestTier1CompatPersistConnZstdAndModSecLimits(t *testing.T) {
	v := validVhost()
	arts, err := RenderVhost(testSitesRoot, testCertsRoot, v)
	if err != nil {
		t.Fatalf("RenderVhost default: %v", err)
	}
	vh := string(arts[1].Content)
	if !strings.Contains(vh, "persistConn             0") {
		t.Fatalf("expected LSAPI persistConn 0, got:\n%s", vh)
	}
	if strings.Contains(vh, "persistConn             1") {
		t.Fatalf("LSAPI persistConn must not be 1:\n%s", vh)
	}
	if strings.Contains(vh, "enableZstd") {
		t.Fatalf("enableZstd must not be emitted when EnableZstd is false:\n%s", vh)
	}

	v.EnableZstd = true
	v.WAF = true
	v.ModSecRespBodyLimit = 2097152
	v.ModSecRespBodyLimitAction = "ProcessPartial"
	arts, err = RenderVhost(testSitesRoot, testCertsRoot, v)
	if err != nil {
		t.Fatalf("RenderVhost with zstd+modsec: %v", err)
	}
	vh = string(arts[1].Content)
	for _, want := range []string{
		"enableZstd                1",
		"SecResponseBodyLimit 2097152",
		"SecResponseBodyLimitAction ProcessPartial",
	} {
		if !strings.Contains(vh, want) {
			t.Fatalf("rendered vhconf missing %q:\n%s", want, vh)
		}
	}

	// BuildDesiredVhost parses optional zstd and modsec flags.
	st := &store.Site{
		ID:           "sitez",
		Name:         "z.example.com",
		Status:       "active",
		FeatureFlags: `{"waf_enabled":true,"enable_zstd":true,"modsec_resp_body_limit":1048576,"modsec_resp_body_limit_action":"Reject"}`,
	}
	dv := BuildDesiredVhost(st, nil, "8.5", nil, DesiredVhostOptions{SitesRoot: testSitesRoot, CertsRoot: testCertsRoot})
	if !dv.EnableZstd || !dv.WAF || dv.ModSecRespBodyLimit != 1048576 || dv.ModSecRespBodyLimitAction != "Reject" {
		t.Fatalf("unexpected desired vhost flags: %+v", dv)
	}

	// Validation rejects out-of-range ModSec limit and invalid action.
	badLimit := validVhost()
	badLimit.ModSecRespBodyLimit = 1024
	if err := badLimit.Validate(testSitesRoot, testCertsRoot); err == nil {
		t.Fatal("expected error for ModSecRespBodyLimit < 65536")
	}
	badLimit.ModSecRespBodyLimit = 104857601
	if err := badLimit.Validate(testSitesRoot, testCertsRoot); err == nil {
		t.Fatal("expected error for ModSecRespBodyLimit > 104857600")
	}
	badAction := validVhost()
	badAction.ModSecRespBodyLimitAction = "Drop"
	if err := badAction.Validate(testSitesRoot, testCertsRoot); err == nil {
		t.Fatal("expected error for invalid ModSecRespBodyLimitAction")
	}
}

func TestProxyProfileDefaultsAndNormalizeSlots(t *testing.T) {
	for _, prof := range []string{"ai-chat", "ai-inference", "mcp"} {
		gp := GenericProxy{Profile: prof}
		ApplyProxyProfileDefaults(&gp)
		if !gp.Streaming || gp.InitTimeout != 300 {
			t.Fatalf("profile %s defaults mismatch: %+v", prof, gp)
		}
		gpExplicit := GenericProxy{Profile: prof, InitTimeout: 120}
		ApplyProxyProfileDefaults(&gpExplicit)
		if !gpExplicit.Streaming || gpExplicit.InitTimeout != 120 {
			t.Fatalf("profile %s overwrote explicit InitTimeout: %+v", prof, gpExplicit)
		}
	}

	wsGP := GenericProxy{Profile: "websocket"}
	ApplyProxyProfileDefaults(&wsGP)
	if !wsGP.WebSocket || wsGP.InitTimeout != 60 {
		t.Fatalf("websocket defaults mismatch: %+v", wsGP)
	}

	defGP := GenericProxy{}
	ApplyProxyProfileDefaults(&defGP)
	if defGP.Profile != "custom" || defGP.Streaming || defGP.WebSocket || defGP.InitTimeout != 60 {
		t.Fatalf("empty profile defaults mismatch: %+v", defGP)
	}

	if _, err := NormalizeLoadBalancerSlots([]ProxyBackend{
		{Addr: "127.0.0.1:8001", Weight: 20, Enabled: true},
		{Addr: "127.0.0.1:8002", Weight: 40, Enabled: true},
		{Addr: "127.0.0.1:8003", Weight: 0, Enabled: true},
	}); err == nil {
		t.Fatal("expected error when GCD(20,40,1)=1 yields 61 > 32 slots")
	}
}

func TestNormalizeLoadBalancerSlotsCases(t *testing.T) {
	slots, err := NormalizeLoadBalancerSlots([]ProxyBackend{
		{Addr: "127.0.0.1:8001", Weight: 20, Enabled: true},
		{Addr: "127.0.0.1:8002", Weight: 40, Enabled: true},
	})
	if err != nil || !reflect.DeepEqual(slots, []int{1, 2}) {
		t.Fatalf("expected [1 2], got %v err=%v", slots, err)
	}

	slotsDefault, err := NormalizeLoadBalancerSlots([]ProxyBackend{
		{Addr: "127.0.0.1:8001", Weight: 0, Enabled: true},
		{Addr: "127.0.0.1:8002", Weight: 0, Enabled: true},
	})
	if err != nil || !reflect.DeepEqual(slotsDefault, []int{1, 1}) {
		t.Fatalf("expected [1 1], got %v err=%v", slotsDefault, err)
	}

	if _, err := NormalizeLoadBalancerSlots([]ProxyBackend{
		{Addr: "127.0.0.1:8001", Weight: 17, Enabled: true},
		{Addr: "127.0.0.1:8002", Weight: 16, Enabled: true},
	}); err == nil {
		t.Fatal("expected error when normalized slots exceed 32")
	}

	if _, err := NormalizeLoadBalancerSlots([]ProxyBackend{
		{Addr: "127.0.0.1:8001", Weight: 101, Enabled: true},
	}); err == nil {
		t.Fatal("expected error for weight > 100")
	}
	if _, err := NormalizeLoadBalancerSlots([]ProxyBackend{
		{Addr: "127.0.0.1:8001", Weight: -1, Enabled: true},
	}); err == nil {
		t.Fatal("expected error for weight < 0")
	}
}

func TestGenericProxySingleMultiLBStripPrefixAndAIStreaming(t *testing.T) {
	// 1. Single enabled backend (1 disabled + 1 enabled) uses type proxy without _b1 suffix.
	vSingle := validVhost()
	vSingle.GenericProxies = []GenericProxy{{
		Name:         "chat",
		PathPrefix:   "/chat",
		UpstreamAddr: "127.0.0.1:9999",
		Profile:      "ai-chat",
		WebSocket:    true,
		StripPrefix:  true,
		Backends: []ProxyBackend{
			{Addr: "127.0.0.1:8080", Weight: 1, Enabled: false},
			{Addr: "127.0.0.1:8001", Weight: 1, Enabled: true},
		},
	}}
	arts, err := RenderVhost(testSitesRoot, testCertsRoot, vSingle)
	if err != nil {
		t.Fatalf("RenderVhost single: %v", err)
	}
	vh := string(arts[1].Content)
	for _, want := range []string{
		"extprocessor chat {",
		"type                    proxy",
		"address                 127.0.0.1:8001",
		"initTimeout             300",
		"RewriteRule ^/chat(?:/(.*))?$ http://chat/$1 [P,L]",
		"vhWebsocket chat_ws {",
	} {
		if !strings.Contains(vh, want) {
			t.Fatalf("single backend vhconf missing %q:\n%s", want, vh)
		}
	}
	if strings.Contains(vh, "type                    loadbalancer") || strings.Contains(vh, "chat_b1") {
		t.Fatalf("single enabled backend must not render loadbalancer:\n%s", vh)
	}

	// 2. Multi enabled backends render _b1/_b2, loadbalancer extprocessor & context, GCD slots,
	//    WS pointing to first enabled backend, and QuoteMeta-escaped strip_prefix rule.
	vLB := validVhost()
	vLB.GenericProxies = []GenericProxy{{
		Name:        "api_pool",
		PathPrefix:  "/api.v1/",
		Profile:     "ai-inference",
		WebSocket:   true,
		StripPrefix: true,
		Backends: []ProxyBackend{
			{Addr: "127.0.0.1:7000", Weight: 5, Enabled: false},
			{Addr: "127.0.0.1:7001", Weight: 20, Enabled: true},
			{Addr: "127.0.0.1:7002", Weight: 40, Enabled: true},
		},
	}}
	arts, err = RenderVhost(testSitesRoot, testCertsRoot, vLB)
	if err != nil {
		t.Fatalf("RenderVhost LB: %v", err)
	}
	vh = string(arts[1].Content)
	for _, want := range []string{
		"extprocessor api_pool_b1 {",
		"address                 127.0.0.1:7001",
		"extprocessor api_pool_b2 {",
		"address                 127.0.0.1:7002",
		"extprocessor api_pool {",
		"type                    loadbalancer",
		"workers                 proxy::api_pool_b1,proxy::api_pool_b2,proxy::api_pool_b2",
		"context /api.v1/ {\n  type                    loadbalancer\n  handler                 api_pool",
		"initTimeout             300",
		"RewriteCond %{REQUEST_URI} !^/\\.well-known/acme-challenge/",
		`RewriteRule ^/api\.v1(?:/(.*))?$ http://api_pool/$1 [P,L]`,
		"vhWebsocket api_pool_ws {\n  uri                     /api.v1/\n  address                 127.0.0.1:7001",
	} {
		if !strings.Contains(vh, want) {
			t.Fatalf("LB vhconf missing %q:\n%s", want, vh)
		}
	}
	if strings.Contains(vh, "127.0.0.1:7000") {
		t.Fatalf("disabled backend leaked into rendered vhconf:\n%s", vh)
	}

	// 3. StripPrefix on "/" is ignored (no rewrite rule emitted).
	vRoot := validVhost()
	vRoot.GenericProxies = []GenericProxy{{
		Name:         "root_p",
		PathPrefix:   "/",
		UpstreamAddr: "127.0.0.1:8080",
		StripPrefix:  true,
	}}
	arts, err = RenderVhost(testSitesRoot, testCertsRoot, vRoot)
	if err != nil {
		t.Fatalf("RenderVhost root strip_prefix: %v", err)
	}
	if strings.Contains(string(arts[1].Content), "RewriteRule") || strings.Contains(string(arts[1].Content), "<<<END_rules") {
		t.Fatalf("StripPrefix on / must not emit rewrite rules:\n%s", string(arts[1].Content))
	}

	// 4. Negative validation cases.
	bad := []struct {
		name string
		gp   GenericProxy
	}{
		{"invalid_profile", GenericProxy{Name: "p", PathPrefix: "/p", UpstreamAddr: "127.0.0.1:4000", Profile: "bogus"}},
		{"timeout_low", GenericProxy{Name: "p", PathPrefix: "/p", UpstreamAddr: "127.0.0.1:4000", InitTimeout: 4}},
		{"timeout_high", GenericProxy{Name: "p", PathPrefix: "/p", UpstreamAddr: "127.0.0.1:4000", InitTimeout: 601}},
		{"all_disabled", GenericProxy{Name: "p", PathPrefix: "/p", UpstreamAddr: "127.0.0.1:4000", Backends: []ProxyBackend{{Addr: "127.0.0.1:4000", Weight: 1, Enabled: false}}}},
		{"empty_upstream_and_backends", GenericProxy{Name: "p", PathPrefix: "/p"}},
		{"too_many_backends", GenericProxy{Name: "p", PathPrefix: "/p", Backends: []ProxyBackend{
			{Addr: "127.0.0.1:4001", Enabled: true}, {Addr: "127.0.0.1:4002", Enabled: true},
			{Addr: "127.0.0.1:4003", Enabled: true}, {Addr: "127.0.0.1:4004", Enabled: true},
			{Addr: "127.0.0.1:4005", Enabled: true}, {Addr: "127.0.0.1:4006", Enabled: true},
			{Addr: "127.0.0.1:4007", Enabled: true}, {Addr: "127.0.0.1:4008", Enabled: true},
			{Addr: "127.0.0.1:4009", Enabled: true},
		}}},
		{"lb_non_loopback", GenericProxy{Name: "p", PathPrefix: "/p", Backends: []ProxyBackend{
			{Addr: "127.0.0.1:4001", Weight: 1, Enabled: true},
			{Addr: "192.168.1.5:4002", Weight: 1, Enabled: true},
		}}},
		{"lb_slots_exceeded", GenericProxy{Name: "p", PathPrefix: "/p", Backends: []ProxyBackend{
			{Addr: "127.0.0.1:4001", Weight: 17, Enabled: true},
			{Addr: "127.0.0.1:4002", Weight: 16, Enabled: true},
		}}},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			vx := validVhost()
			vx.GenericProxies = []GenericProxy{tc.gp}
			if err := vx.Validate(testSitesRoot, testCertsRoot); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestBuildDesiredVhostFromStoreLoadsProxyLBFields(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "desired.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	site := store.Site{
		ID:           "aisite",
		Name:         "ai.example.com",
		LinuxUser:    "www-aisite",
		HomeDir:      "/srv/llstack/sites/aisite/home",
		Status:       "active",
		AppType:      "php",
		FeatureFlags: `{"enable_zstd":true,"waf_enabled":true,"modsec_resp_body_limit":524288,"modsec_resp_body_limit_action":"Reject"}`,
		Limits:       `{}`,
	}
	if err := db.InsertSite(ctx, site); err != nil {
		t.Fatal(err)
	}
	if _, err := db.InsertSiteProxy(ctx, store.SiteProxy{
		SiteID:           "aisite",
		Name:             "llm",
		PathPrefix:       "/v1",
		UpstreamAddr:     "127.0.0.1:8001",
		WebSocket:        true,
		ExtraHeadersJSON: `{}`,
		Profile:          "ai-chat",
		Streaming:        true,
		InitTimeout:      300,
		StripPrefix:      true,
		BackendsJSON:     `[{"addr":"127.0.0.1:8001","weight":2,"enabled":true},{"addr":"127.0.0.1:8002","weight":1,"enabled":true}]`,
		Enabled:          true,
	}); err != nil {
		t.Fatal(err)
	}

	got, err := BuildDesiredVhostFromStore(ctx, db, &site, DesiredVhostOptions{
		SitesRoot: testSitesRoot,
		CertsRoot: testCertsRoot,
	})
	if err != nil {
		t.Fatalf("BuildDesiredVhostFromStore: %v", err)
	}
	if !got.EnableZstd || got.ModSecRespBodyLimit != 524288 || got.ModSecRespBodyLimitAction != "Reject" {
		t.Fatalf("unexpected vhost flags: %+v", got)
	}
	if len(got.GenericProxies) != 1 {
		t.Fatalf("expected 1 generic proxy, got %d", len(got.GenericProxies))
	}
	gp := got.GenericProxies[0]
	if gp.Profile != "ai-chat" || !gp.Streaming || gp.InitTimeout != 300 || !gp.StripPrefix || len(gp.Backends) != 2 {
		t.Fatalf("unexpected generic proxy loaded from store: %+v", gp)
	}
	if _, err := RenderVhost(testSitesRoot, testCertsRoot, got); err != nil {
		t.Fatalf("RenderVhost failed for loaded vhost: %v", err)
	}

	// Invalid backends_json fails closed.
	if _, err := db.InsertSiteProxy(ctx, store.SiteProxy{
		SiteID:       "aisite",
		Name:         "bad_json",
		PathPrefix:   "/bad",
		UpstreamAddr: "127.0.0.1:8003",
		BackendsJSON: `{not-json`,
		Enabled:      true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := BuildDesiredVhostFromStore(ctx, db, &site, DesiredVhostOptions{
		SitesRoot: testSitesRoot,
		CertsRoot: testCertsRoot,
	}); err == nil {
		t.Fatal("expected error for malformed backends_json")
	}
}

func TestBuildStripPrefixRuleRegexBoundaries(t *testing.T) {
	rule := buildStripPrefixRule("/api", "api_h")
	want := "RewriteRule ^/api(?:/(.*))?$ http://api_h/$1 [P,L]"
	if rule != want {
		t.Fatalf("buildStripPrefixRule = %q, want %q", rule, want)
	}
	// Extract pattern between "RewriteRule " and " http://".
	fields := strings.Fields(rule)
	if len(fields) < 2 {
		t.Fatalf("unexpected rule format: %q", rule)
	}
	re, err := regexp.Compile(fields[1])
	if err != nil {
		t.Fatalf("compile pattern %q: %v", fields[1], err)
	}
	for _, tc := range []struct {
		uri  string
		want bool
		cap  string
	}{
		{"/api", true, ""},
		{"/api/", true, ""},
		{"/api/v1/chat", true, "v1/chat"},
		{"/apix", false, ""},
		{"/api-v2", false, ""},
		{"/api.json", false, ""},
		{"/ap", false, ""},
	} {
		m := re.FindStringSubmatch(tc.uri)
		got := m != nil
		if got != tc.want {
			t.Errorf("uri %q: match=%v, want %v", tc.uri, got, tc.want)
			continue
		}
		if tc.want && m[1] != tc.cap {
			t.Errorf("uri %q: capture=%q, want %q", tc.uri, m[1], tc.cap)
		}
	}
}

func TestRenderVhostAppliesProfileDefaultsOnCopy(t *testing.T) {
	v := validVhost()
	v.GenericProxies = []GenericProxy{{
		Name:         "wsapp",
		PathPrefix:   "/ws",
		UpstreamAddr: "127.0.0.1:9001",
		Profile:      "websocket",
		WebSocket:    false,
		InitTimeout:  0,
	}}
	arts, err := RenderVhost(testSitesRoot, testCertsRoot, v)
	if err != nil {
		t.Fatalf("RenderVhost: %v", err)
	}
	vh := string(arts[1].Content)
	for _, want := range []string{"initTimeout             60", "vhWebsocket wsapp_ws {"} {
		if !strings.Contains(vh, want) {
			t.Fatalf("expected %q in rendered vhconf:\n%s", want, vh)
		}
	}
}

func TestValidateProxyCollisionsDisabledBackendsAndModSecAction(t *testing.T) {
	// 1. ProxyApp name vs GenericProxy name
	v := validVhost()
	v.ProxyApps = []ProxyApp{{Name: "dup", Path: "/node", Port: 3000}}
	v.GenericProxies = []GenericProxy{{Name: "dup", PathPrefix: "/gp", UpstreamAddr: "127.0.0.1:8001"}}
	if err := v.Validate(testSitesRoot, testCertsRoot); err == nil {
		t.Fatal("expected collision between ProxyApp.Name and GenericProxy.Name")
	}

	// 2. Derived LB node name <name>_b1 collision
	v = validVhost()
	v.GenericProxies = []GenericProxy{
		{
			Name:       "pool",
			PathPrefix: "/pool",
			Backends: []ProxyBackend{
				{Addr: "127.0.0.1:8001", Weight: 1, Enabled: true},
				{Addr: "127.0.0.1:8002", Weight: 1, Enabled: true},
			},
		},
		{Name: "pool_b1", PathPrefix: "/other", UpstreamAddr: "127.0.0.1:8003"},
	}
	if err := v.Validate(testSitesRoot, testCertsRoot); err == nil {
		t.Fatal("expected collision with derived LB node name pool_b1")
	}

	// 3. Derived WebSocket block name <name>_ws collision (via Profile="websocket")
	v = validVhost()
	v.ProxyApps = []ProxyApp{{Name: "chat_ws", Path: "/ws-app", Port: 3001}}
	v.GenericProxies = []GenericProxy{
		{Name: "chat", PathPrefix: "/chat", Profile: "websocket", UpstreamAddr: "127.0.0.1:8004"},
	}
	if err := v.Validate(testSitesRoot, testCertsRoot); err == nil {
		t.Fatal("expected collision with derived websocket block name chat_ws")
	}

	// 4. ProxyApp.Path vs GenericProxy.PathPrefix collision (normalizing trailing slash)
	v = validVhost()
	v.ProxyApps = []ProxyApp{{Name: "nodeapi", Path: "/api/", Port: 3002}}
	v.GenericProxies = []GenericProxy{
		{Name: "gpapi", PathPrefix: "/api", UpstreamAddr: "127.0.0.1:8005"},
	}
	if err := v.Validate(testSitesRoot, testCertsRoot); err == nil {
		t.Fatal("expected collision between ProxyApp.Path /api/ and GenericProxy.PathPrefix /api")
	}

	// 5. Disabled non-loopback backend must be rejected
	v = validVhost()
	v.GenericProxies = []GenericProxy{{
		Name:       "ssrf",
		PathPrefix: "/ssrf",
		Backends: []ProxyBackend{
			{Addr: "10.0.0.1:8080", Weight: 1, Enabled: false},
			{Addr: "127.0.0.1:8001", Weight: 1, Enabled: true},
		},
	}}
	if err := v.Validate(testSitesRoot, testCertsRoot); err == nil {
		t.Fatal("expected disabled non-loopback backend to fail validation")
	}

	// 6. ModSecRespBodyLimitAction without ModSecRespBodyLimit must be rejected
	v = validVhost()
	v.ModSecRespBodyLimitAction = "Reject"
	v.ModSecRespBodyLimit = 0
	if err := v.Validate(testSitesRoot, testCertsRoot); err == nil {
		t.Fatal("expected error when ModSecRespBodyLimitAction is set without ModSecRespBodyLimit")
	}
}
