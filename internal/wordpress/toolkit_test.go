package wordpress

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/crypto"
	"github.com/web-casa/llstack-panel/internal/redis"
	"github.com/web-casa/llstack-panel/internal/site"
	"github.com/web-casa/llstack-panel/internal/store"
)

type fakeWPPriv struct {
	scanState     map[string]any
	hardenCalls   [][]string
	redisSocket   string
	redisPassword string
}

func (f *fakeWPPriv) Call(ctx context.Context, op string, args map[string]any) (map[string]any, error) {
	switch op {
	case "wp.scan":
		return f.scanState, nil
	case "wp.harden":
		var acts []string
		switch v := args["actions"].(type) {
		case []string:
			acts = v
		}
		f.hardenCalls = append(f.hardenCalls, acts)
		for _, a := range acts {
			switch a {
			case "wp_config_perms":
				f.scanState["wp_config_perms_ok"] = true
				f.scanState["wp_config_mode"] = "0640"
			case "disallow_file_edit":
				f.scanState["disallow_file_edit"] = true
			case "disable_wp_debug":
				f.scanState["wp_debug"] = false
			case "remove_readme":
				f.scanState["readme_exists"] = false
			case "htaccess_hardening":
				f.scanState["htaccess_protects_wp_config"] = true
				f.scanState["htaccess_blocks_xmlrpc"] = true
				f.scanState["htaccess_disables_indexes"] = true
			case "uploads_no_php":
				f.scanState["uploads_no_php"] = true
			case "redis_cache":
				f.redisSocket, _ = args["redis_socket"].(string)
				f.redisPassword, _ = args["redis_password"].(string)
				f.scanState["redis_cache_configured"] = true
				f.scanState["redis_socket_path"] = f.redisSocket
			}
		}
		return map[string]any{"site": args["site"], "applied": acts}, nil
	case "wp.action":
		return map[string]any{"site": args["site"], "raw": "ok"}, nil
	case "redis.status":
		return map[string]any{"available": true, "backend": "valkey", "active": true, "socket_ready": true}, nil
	case "redis.apply":
		siteID, _ := args["site"].(string)
		return map[string]any{
			"backend":     "valkey",
			"socket_path": "/run/llstack/redis/" + siteID + "/redis.sock",
			"service":     "llstack-redis-" + siteID + ".service",
			"slice":       "llstack-site-" + siteID + ".slice",
		}, nil
	default:
		return nil, errors.New("unexpected op: " + op)
	}
}

func TestIsVersionAffected(t *testing.T) {
	cases := []struct {
		inst, from, to string
		want           bool
	}{
		{"5.9.8", "*", "<=5.9.9", true},
		{"5.9.10", "*", "<=5.9.9", false},
		{"5.9.9", "*", "<5.9.9", false},
		{"6.4.2", ">=6.4.0", "<6.4.3", true},
		{"6.3.9", ">=6.4.0", "<6.4.3", false},
		{"2.0.10", ">=2.0.2", "<=2.0.9", false}, // numeric compare (10 > 9)
		{"", "*", "*", false},
	}
	for _, tc := range cases {
		if got := IsVersionAffected(tc.inst, tc.from, tc.to); got != tc.want {
			t.Fatalf("IsVersionAffected(%q, %q, %q) = %v, want %v", tc.inst, tc.from, tc.to, got, tc.want)
		}
	}
}

func TestWordPressToolkitScanCVEHardeningAndRedisCache(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "wp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	limits, _ := json.Marshal(site.DefaultLimits())
	if err := st.InsertSite(ctx, store.Site{
		ID: "site001", Name: "wp.example.com", LinuxUser: "www-site001",
		HomeDir: "/srv/llstack/sites/site001/home", Status: "active",
		FeatureFlags: `{}`, Limits: string(limits),
	}); err != nil {
		t.Fatal(err)
	}

	// Mock Wordfence Intelligence v2 production feed
	feed := map[string]any{
		"wf-001": map[string]any{
			"id":         "wf-001",
			"title":      "Contact Form 7 <= 5.9.8 Arbitrary Issue",
			"cve":        "CVE-2025-99999",
			"references": []string{"https://www.wordfence.com/threat-intel/vulnerabilities/id/wf-001"},
			"cvss":       map[string]any{"score": 8.8, "rating": "High"},
			"software": []any{
				map[string]any{
					"type":             "plugin",
					"slug":             "contact-form-7",
					"patched_versions": []string{"5.9.9"},
					"affected_versions": map[string]any{
						"* - 5.9.8": map[string]any{
							"from_version":   "*",
							"from_inclusive": true,
							"to_version":     "5.9.8",
							"to_inclusive":   true,
						},
					},
				},
			},
		},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(feed)
	}))
	defer srv.Close()

	fp := &fakeWPPriv{
		scanState: map[string]any{
			"site":                        "site001",
			"wp_path":                     "/srv/llstack/sites/site001/home",
			"detected":                    true,
			"wp_version":                  "6.7.1",
			"table_prefix":                "wp_",
			"wp_debug":                    true,
			"disallow_file_edit":          false,
			"wp_config_mode":              "0644",
			"wp_config_perms_ok":          false,
			"readme_exists":               true,
			"htaccess_exists":             false,
			"htaccess_protects_wp_config": false,
			"htaccess_blocks_xmlrpc":      false,
			"htaccess_disables_indexes":   false,
			"uploads_no_php":              false,
			"wp_cli_available":            false,
			"plugins": []map[string]any{
				{"slug": "contact-form-7", "name": "Contact Form 7", "version": "5.9.8"},
			},
			"themes": []map[string]any{
				{"slug": "twentytwentyfive", "name": "Twenty Twenty-Five", "version": "1.0"},
			},
		},
	}

	au := audit.New(st)
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)
	cipher, err := crypto.New(masterKey)
	if err != nil {
		t.Fatal(err)
	}
	redisSvc := redis.NewService(st, fp, cipher, au)

	svc := NewService(st, nil, fp, "/srv/llstack/sites", au)
	svc.SetRedisService(redisSvc)
	svc.vulnFeedURL = srv.URL
	svc.httpClient = srv.Client()

	// 1. Sync Wordfence CVE DB
	vStat, err := svc.SyncVulnerabilities(ctx, "admin")
	if err != nil || vStat.Count != 1 {
		t.Fatalf("SyncVulnerabilities: stat=%+v err=%v", vStat, err)
	}

	// 2. Initial security scan catches 9 failed checks + 1 matched CVE
	rep1, err := svc.SecurityScan(ctx, "site001", "admin")
	if err != nil {
		t.Fatalf("SecurityScan: %v", err)
	}
	if len(rep1.Checks) != 10 || len(rep1.Vulnerabilities) != 1 || rep1.Vulnerabilities[0].CVE != "CVE-2025-99999" {
		t.Fatalf("unexpected initial security report: %+v", rep1)
	}
	if rep1.Score >= 30 {
		t.Fatalf("expected low initial security score, got %d", rep1.Score)
	}

	// 3. Apply all automated hardening actions -> score jumps up significantly
	rep2, applied, err := svc.Harden(ctx, "site001", nil, "admin")
	if err != nil {
		t.Fatalf("Harden: %v", err)
	}
	if len(applied) != 6 || rep2.PassedCount != 8 {
		t.Fatalf("expected 6 applied actions and 8 passed checks (prefix + CVE still pending), got applied=%v passed=%d", applied, rep2.PassedCount)
	}

	// 4. Configure Per-User Valkey/Redis object cache bridge (auto-enabling per-site Valkey)
	rcRes, err := svc.ConfigureRedisCache(ctx, "site001", true, "admin")
	if err != nil {
		t.Fatalf("ConfigureRedisCache: %v", err)
	}
	if !rcRes.Configured || rcRes.SocketPath != "/run/llstack/redis/site001/redis.sock" || fp.redisPassword == "" {
		t.Fatalf("unexpected redis cache result: %+v passLen=%d", rcRes, len(fp.redisPassword))
	}

	// 5. Auto-update policy roundtrip
	pol, err := svc.SetAutoUpdate(ctx, "site001", AutoUpdatePolicy{Core: "major", Plugins: true, Themes: false}, "admin")
	if err != nil || pol.Core != "major" || !pol.Plugins {
		t.Fatalf("SetAutoUpdate: %+v err=%v", pol, err)
	}
	gotPol, err := svc.GetAutoUpdate(ctx, "site001")
	if err != nil || gotPol.Core != "major" || !gotPol.Plugins {
		t.Fatalf("GetAutoUpdate: %+v err=%v", gotPol, err)
	}

	// 6. ListInstances returns site001
	insts, err := svc.ListInstances(ctx)
	if err != nil || len(insts) != 1 || insts[0].SiteID != "site001" {
		t.Fatalf("ListInstances: %+v err=%v", insts, err)
	}
}
