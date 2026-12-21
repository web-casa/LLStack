package priv

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func buildTestSHMPage(flags uint32, epoch uint64) []byte {
	page := make([]byte, MetricsStructSize)
	binary.LittleEndian.PutUint32(page[0:4], MetricsMagic)
	binary.LittleEndian.PutUint32(page[4:8], MetricsVersion)
	binary.LittleEndian.PutUint32(page[8:12], MetricsStructSize)
	binary.LittleEndian.PutUint32(page[12:16], 7) // generation
	binary.LittleEndian.PutUint64(page[16:24], 1700000000)
	binary.LittleEndian.PutUint32(page[24:28], flags)

	// CL1
	binary.LittleEndian.PutUint64(page[64:72], 1234)
	// CL6
	binary.LittleEndian.PutUint64(page[384:392], 55)
	// CL7
	binary.LittleEndian.PutUint64(page[448:456], 99)
	// CL8
	binary.LittleEndian.PutUint64(page[512:520], 42)
	// CL9
	binary.LittleEndian.PutUint64(page[OffsetCL9PolicyEpoch:OffsetCL9PolicyEpoch+8], epoch)
	binary.LittleEndian.PutUint64(page[OffsetCL9DirPlanHits:OffsetCL9DirPlanHits+8], 333)
	binary.LittleEndian.PutUint64(page[OffsetCL9StatCacheHits:OffsetCL9StatCacheHits+8], 444)
	binary.LittleEndian.PutUint64(page[OffsetCL9StatCacheNeg:OffsetCL9StatCacheNeg+8], 11)
	// CL10
	binary.LittleEndian.PutUint64(page[OffsetCL10EdgeAuthPass:OffsetCL10EdgeAuthPass+8], 101)
	binary.LittleEndian.PutUint64(page[OffsetCL10EdgeAuthDeny:OffsetCL10EdgeAuthDeny+8], 22)
	binary.LittleEndian.PutUint64(page[OffsetCL10EdgeAuthRateLimit:OffsetCL10EdgeAuthRateLimit+8], 3)
	return page
}

func TestDetectOLSIdentity(t *testing.T) {
	tmp := t.TempDir()

	// 1. Dedicated workerUser + workerVault 1
	conf := filepath.Join(tmp, "httpd_config.conf")
	body := "# comment\nuser nobody\ngroup nogroup\nworkerUser lswrkr\nworkerVault 1\n"
	if err := os.WriteFile(conf, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	id := detectOLSIdentity(conf)
	if id.MasterUser != "nobody" || id.WorkerUser != "lswrkr" || id.WorkerGroup != "nogroup" || !id.WorkerVault {
		t.Fatalf("unexpected identity: %+v", id)
	}
	wu, wg := detectOLSWorker(conf)
	if wu != "lswrkr" || wg != "nogroup" {
		t.Fatalf("detectOLSWorker mismatch: %q %q", wu, wg)
	}

	// 2. Rejects privileged groups (root/wheel/sudo/docker/adm)
	for _, privGrp := range []string{"root", "wheel", "sudo", "docker", "adm"} {
		c := filepath.Join(tmp, "priv_"+privGrp+".conf")
		if err := os.WriteFile(c, []byte("user nobody\ngroup "+privGrp+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		got := detectOLSIdentity(c)
		if got.WorkerGroup == privGrp && (privGrp != "root" || hasGroup("nogroup") || hasGroup("nobody")) {
			t.Errorf("privileged group %q was NOT rejected: %+v", privGrp, got)
		}
	}

	// 3. Fallback when workerUser is absent
	confNoWorker := filepath.Join(tmp, "noworker.conf")
	if err := os.WriteFile(confNoWorker, []byte("user www-data\ngroup nogroup\nworkerVault 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got := detectOLSIdentity(confNoWorker)
	if got.MasterUser != "www-data" || got.WorkerUser != "www-data" || got.WorkerVault {
		t.Fatalf("unexpected fallback identity: %+v", got)
	}
}

func hasGroup(name string) bool {
	_, err := lookupGroupID(name)
	return err == nil
}

func TestOlsInstallBundleExistingLscacheChownNoChmod(t *testing.T) {
	tmp := t.TempDir()
	siteDir := filepath.Join(tmp, "site001")
	cacheDir := filepath.Join(siteDir, "lscache")
	if err := os.MkdirAll(cacheDir, 0o750); err != nil {
		t.Fatal(err)
	}
	olsConf := filepath.Join(tmp, "httpd_config.conf")
	if err := os.WriteFile(olsConf, []byte("user nobody\ngroup nogroup\nworkerUser lswrkr\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := testCfg()
	cfg.sitesRoot = tmp
	cfg.olsConfPath = olsConf

	raw := mustJSON(t, map[string]any{
		"site":  "site001",
		"files": []map[string]any{{"name": "vhconf.conf", "content": "# ok"}},
	})
	p, _, err := newRegistry(cfg)["ols.install_bundle"](cfg, raw)
	if err != nil {
		t.Fatalf("ols.install_bundle: %v", err)
	}
	var sawChown, sawChmod bool
	for _, a := range p.actions {
		if a.kind == actExec && a.exec.bin == binPaths["chown"] {
			if strings.Join(a.exec.args, " ") == "-h lswrkr:nogroup "+cacheDir {
				sawChown = true
			}
		}
		if a.kind == actExec && a.exec.bin == binPaths["chmod"] {
			sawChmod = true
		}
	}
	if !sawChown {
		t.Fatalf("expected chown -h lswrkr:nogroup %s for existing lscache dir", cacheDir)
	}
	if sawChmod {
		t.Fatal("must NOT run chmod on existing lscache dir (RestrictSUIDSGID)")
	}
}

func TestSHMReadAndBumpPolicyEpoch(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux-only SHM test")
	}
	tmp := t.TempDir()

	// 1. Missing SHM -> Read unavailable, Bump unsupported_legacy
	missing := filepath.Join(tmp, "missing.shm")
	if _, status, err := ReadLitehttpdMetricsSHM(missing); status != "unavailable" || err == nil {
		t.Fatalf("expected unavailable, got status=%q err=%v", status, err)
	}
	if epoch, status, err := BumpLitehttpdPolicyEpoch(missing); epoch != 0 || status != "unsupported_legacy" || err != nil {
		t.Fatalf("expected unsupported_legacy for missing shm, got epoch=%d status=%q err=%v", epoch, status, err)
	}

	// 2. Valid CL6..CL10 SHM page -> decode + atomic bump
	shmPath := filepath.Join(tmp, "metrics.shm")
	flags := FeatCL6 | FeatCL7 | FeatCL8 | FeatCL9 | FeatCL10
	if err := os.WriteFile(shmPath, buildTestSHMPage(flags, 10), 0o600); err != nil {
		t.Fatal(err)
	}
	m, status, err := ReadLitehttpdMetricsSHM(shmPath)
	if err != nil || status != "ok" {
		t.Fatalf("ReadLitehttpdMetricsSHM failed: status=%q err=%v", status, err)
	}
	if !m.HasCL6 || !m.HasCL7 || !m.HasCL8 || !m.HasCL9 || !m.HasCL10 {
		t.Fatalf("expected CL6..CL10 flags set: %+v", m)
	}
	if m.RequestsTotal != 1234 || m.PolicyEpoch != 10 || m.DirPlanHitsTotal != 333 || m.StatCacheHitsTotal != 444 || m.StatCacheNegHitsTotal != 11 {
		t.Fatalf("unexpected CL1/CL9 values: %+v", m)
	}
	if m.EdgeAuthPass != 101 || m.EdgeAuthDeny != 22 || m.EdgeAuthRateLimit != 3 {
		t.Fatalf("unexpected CL10 values: %+v", m)
	}
	newEpoch, bStatus, bErr := BumpLitehttpdPolicyEpoch(shmPath)
	if bErr != nil || bStatus != "bumped" || newEpoch != 11 {
		t.Fatalf("BumpLitehttpdPolicyEpoch: epoch=%d status=%q err=%v", newEpoch, bStatus, bErr)
	}
	m2, _, err := ReadLitehttpdMetricsSHM(shmPath)
	if err != nil || m2.PolicyEpoch != 11 {
		t.Fatalf("expected updated policy_epoch=11, got %d (err=%v)", m2.PolicyEpoch, err)
	}

	// 3. Legacy SHM without FeatCL9 -> unsupported_legacy
	legacyPath := filepath.Join(tmp, "legacy.shm")
	if err := os.WriteFile(legacyPath, buildTestSHMPage(FeatCL6|FeatCL7, 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, bStatus, bErr := BumpLitehttpdPolicyEpoch(legacyPath); bStatus != "unsupported_legacy" || bErr != nil {
		t.Fatalf("expected unsupported_legacy without FeatCL9, got status=%q err=%v", bStatus, bErr)
	}

	// 4. Corrupt size -> invalid / error
	badPath := filepath.Join(tmp, "bad.shm")
	if err := os.WriteFile(badPath, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, rStatus, _ := ReadLitehttpdMetricsSHM(badPath); rStatus != "invalid" {
		t.Fatalf("expected invalid status for bad size, got %q", rStatus)
	}
	if _, bStatus, bErr := BumpLitehttpdPolicyEpoch(badPath); bStatus != "error" || bErr == nil {
		t.Fatalf("expected error status for bad size bump, got status=%q err=%v", bStatus, bErr)
	}

	// 5. Symlink refused
	symPath := filepath.Join(tmp, "sym.shm")
	if err := os.Symlink(shmPath, symPath); err != nil {
		t.Fatal(err)
	}
	if _, rStatus, _ := ReadLitehttpdMetricsSHM(symPath); rStatus != "unavailable" {
		t.Fatalf("expected symlink read rejected, got %q", rStatus)
	}
	if _, bStatus, bErr := BumpLitehttpdPolicyEpoch(symPath); bStatus != "error" || bErr == nil {
		t.Fatalf("expected symlink bump error, got status=%q err=%v", bStatus, bErr)
	}
}

func TestParseAndReadRTReport(t *testing.T) {
	sample := `VERSION: LiteSpeed/1.9.6 Open
UPTIME: 1 day, 02:03:04
BPS_IN: 100, BPS_OUT: 200, SSL_BPS_IN: 300, SSL_BPS_OUT: 400
MAXCONN: 1000, MAXSSL_CONN: 500, PLAINCONN: 10, AVAILCONN: 990, IDLECONN: 5, SSLCONN: 20, AVAILSSL: 480
REQ_RATE []: REQ_PROCESSING: 3, REQ_PER_SEC: 12.5, TOT_REQS: 1000, PUB_CACHE_HITS_PER_SEC: 2.0, TOTAL_PUB_CACHE_HITS: 200, PRIVATE_CACHE_HITS_PER_SEC: 1.0, TOTAL_PRIVATE_CACHE_HITS: 50, STATIC_HITS_PER_SEC: 4.5, TOTAL_STATIC_HITS: 400
REQ_RATE [site001]: REQ_PROCESSING: 2, REQ_PER_SEC: 8.5, TOT_REQS: 700, PUB_CACHE_HITS_PER_SEC: 1.5, TOTAL_PUB_CACHE_HITS: 150, PRIVATE_CACHE_HITS_PER_SEC: 0.5, TOTAL_PRIVATE_CACHE_HITS: 20, STATIC_HITS_PER_SEC: 3.0, TOTAL_STATIC_HITS: 300
EXTAPP [LSAPI] [site001] [lsphp85]: CMAXCONN: 20, EMAXCONN: 20, POOL_SIZE: 4, INUSE_CONN: 2, IDLE_CONN: 2, WAITQ: 7, REQ_PER_SEC: 5.2, TOT_REQS: 500
EOF
`
	snap, ok := ParseRTReport([]byte(sample))
	if !ok || !snap.Available || snap.Status != "ok" {
		t.Fatalf("ParseRTReport failed: ok=%v snap=%+v", ok, snap)
	}
	if snap.GlobalReqRate.TotReqs != 1000 || snap.GlobalReqRate.VHost != "" {
		t.Fatalf("unexpected global req rate: %+v", snap.GlobalReqRate)
	}
	if len(snap.VHostRates) != 1 || snap.VHostRates[0].VHost != "site001" || snap.VHostRates[0].TotReqs != 700 {
		t.Fatalf("unexpected vhost rates: %+v", snap.VHostRates)
	}
	if len(snap.ExtApps) != 1 || snap.ExtApps[0].WaitQDepth != 7 || snap.ExtApps[0].Name != "lsphp85" {
		t.Fatalf("unexpected extapps: %+v", snap.ExtApps)
	}

	// Missing EOF sentinel must be rejected.
	if _, ok := ParseRTReport([]byte("VERSION: LiteSpeed/1.9.6\n")); ok {
		t.Fatal("expected missing EOF to fail ParseRTReport")
	}

	if runtime.GOOS == "linux" {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".rtreport"), []byte(sample), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".rtreport.2"), []byte(sample), 0o644); err != nil {
			t.Fatal(err)
		}
		agg, err := ReadRTReport(dir)
		if err != nil || !agg.Available || agg.Status != "ok" || agg.WorkerFiles != 2 {
			t.Fatalf("ReadRTReport agg failed: err=%v snap=%+v", err, agg)
		}
		if agg.GlobalReqRate.TotReqs != 2000 || agg.ExtApps[0].WaitQDepth != 14 {
			t.Fatalf("expected aggregated totals, got global=%d waitq=%d", agg.GlobalReqRate.TotReqs, agg.ExtApps[0].WaitQDepth)
		}

		// Stale file (>30s) -> skipped, status unavailable
		staleDir := t.TempDir()
		if err := os.Chmod(staleDir, 0o755); err != nil {
			t.Fatal(err)
		}
		staleFile := filepath.Join(staleDir, ".rtreport")
		if err := os.WriteFile(staleFile, []byte(sample), 0o644); err != nil {
			t.Fatal(err)
		}
		old := time.Now().Add(-60 * time.Second)
		_ = os.Chtimes(staleFile, old, old)
		sSnap, _ := ReadRTReport(staleDir)
		if sSnap.Available || sSnap.Status != "unavailable" || sSnap.StaleFiles != 1 {
			t.Fatalf("expected stale report unavailable, got %+v", sSnap)
		}

		// Missing dir -> unavailable
		missSnap, missErr := ReadRTReport(filepath.Join(dir, "does-not-exist"))
		if missErr == nil || missSnap.Available || missSnap.Status != "unavailable" {
			t.Fatalf("expected missing dir unavailable, got err=%v snap=%+v", missErr, missSnap)
		}
	}
}

func TestGlobalModConfigParseUpdateAndCAS(t *testing.T) {
	initial := `# top comment
serverName demo
user nobody
group nogroup

# keep this block verbatim
listener Default {
  address                 *:80
  secure                  0
}

module litehttpd_htaccess {
  ls_enabled              1
  # keep module comment
  customDirective         keep-me
  param <<<END_param
  HTAccessStatCacheTTL 200
  RateLimit 60/1m burst=20 action=challenge
  UnknownCustomKey keep-value
  END_param
}
`
	parsed := ParseGlobalModConfig(initial)
	if parsed.Enabled != "1" || parsed.StatCacheTTLMS != "200" || parsed.RateLimit != "60/1m burst=20 action=challenge" {
		t.Fatalf("unexpected parsed config: %+v", parsed)
	}
	if parsed.ExtraParams["UnknownCustomKey"] != "keep-value" {
		t.Fatalf("expected UnknownCustomKey preserved, got %+v", parsed.ExtraParams)
	}

	updated, err := UpdateGlobalModConfig(initial, GlobalModConfig{
		Enabled:        "1",
		StatCacheTTLMS: "500",
		PolicySignMode: "enforce-root",
		AIPolicy:       "search=allow ai-train=deny ai-input=challenge",
		VerifiedBot:    "On",
		ClearKeys:      []string{"RateLimit"},
	})
	if err != nil {
		t.Fatalf("UpdateGlobalModConfig: %v", err)
	}
	for _, mustKeep := range []string{
		"# top comment",
		"listener Default {",
		"# keep module comment",
		"customDirective         keep-me",
		"UnknownCustomKey keep-value",
		"param <<<END_param",
		"HTAccessStatCacheTTL 500",
		"PolicySignMode enforce-root",
		"AIPolicy search=allow ai-train=deny ai-input=challenge",
		"VerifiedBot On",
		"END_param",
	} {
		if !strings.Contains(updated, mustKeep) {
			t.Errorf("updated config missing %q:\n%s", mustKeep, updated)
		}
	}
	if strings.Contains(updated, "RateLimit ") {
		t.Fatalf("expected RateLimit cleared:\n%s", updated)
	}

	// Reject single-line <<< injection and END_param terminator injection
	badCfgs := []GlobalModConfig{
		{StatCacheTTLMS: "6000"},                             // > 5000
		{PolicySignMode: "bogus"},                            // bad enum
		{RateLimit: "100/999h"},                              // > 86400s
		{AIPolicy: "search=allow search=deny"},               // duplicate key
		{BotChallengeDifficulty: "4"},                        // < 8
		{ExtraParams: map[string]string{"Foo": "bar <<<EOF"}}, // single-line <<<
		{ExtraParams: map[string]string{"Foo": "END_param"}},  // terminator
		{ExtraParams: map[string]string{"BotChallenge": "On"}}, // managed key in extra_params
	}
	for i, bc := range badCfgs {
		if err := ValidateGlobalModConfig(bc); err == nil {
			t.Errorf("bad config %d was NOT rejected: %+v", i, bc)
		}
	}
	// Reject malformed single-line heredoc inside existing file
	badExisting := "module litehttpd_htaccess {\n  ls_enabled 1\n  param BotChallenge <<<END_param\n}\n"
	if _, err := UpdateGlobalModConfig(badExisting, GlobalModConfig{Enabled: "1"}); err == nil {
		t.Fatal("expected malformed single-line heredoc in existing conf to be rejected")
	}

	// Linux CAS conflict + successful update test (reload=false)
	if runtime.GOOS == "linux" {
		tmp := t.TempDir()
		confPath := filepath.Join(tmp, "httpd_config.conf")
		if err := os.WriteFile(confPath, []byte(initial), 0o644); err != nil {
			t.Fatal(err)
		}
		cfg := testCfg()
		cfg.olsConfPath = confPath
		cfg.globalLockPath = filepath.Join(tmp, "global.lock")

		getRes, err := runLitehttpdGlobalConfigGet(context.Background(), cfg, nil)
		if err != nil {
			t.Fatalf("global_config_get: %v", err)
		}
		origSHA := getRes["sha256"].(string)

		// Wrong expected_sha256 -> conflict
		wrongSHA := strings.Repeat("a", 64)
		reloadFalse := false
		rawConflict, _ := json.Marshal(map[string]any{
			"expected_sha256": wrongSHA,
			"reload":          reloadFalse,
			"config":          map[string]any{"stat_cache_ttl_ms": "300"},
		})
		if _, err := runLitehttpdGlobalConfigPut(context.Background(), cfg, rawConflict); err == nil || !strings.Contains(strings.ToLower(err.Error()), "conflict") {
			t.Fatalf("expected CAS conflict error, got %v", err)
		}

		// Matching expected_sha256 -> succeeds
		rawOK, _ := json.Marshal(map[string]any{
			"expected_sha256": origSHA,
			"reload":          reloadFalse,
			"config":          map[string]any{"stat_cache_ttl_ms": "350"},
		})
		putRes, err := runLitehttpdGlobalConfigPut(context.Background(), cfg, rawOK)
		if err != nil {
			t.Fatalf("global_config_put: %v", err)
		}
		if putRes["prev_sha"] != origSHA {
			t.Fatalf("expected prev_sha=%s, got %v", origSHA, putRes["prev_sha"])
		}
	}
}

func TestValidateFirewalldWhitelistTargetAndSources(t *testing.T) {
	// All 7 sources must be valid.
	for _, src := range []string{"manual", "bot-challenge", "brute-force", "rate-limit", "ai-policy", "waf", "worker"} {
		if !validFWSources[src] {
			t.Errorf("missing firewalld source %q", src)
		}
	}

	// Whitelist permits private/VPN ranges and >= /8 (v4), >= /32 (v6)
	good := []struct{ in, want string }{
		{"10.0.0.0/8", "10.0.0.0/8"},
		{"172.16.0.0/12", "172.16.0.0/12"},
		{"192.168.1.5/24", "192.168.1.0/24"},
		{"100.64.0.0/10", "100.64.0.0/10"},
		{"fd00:1234::/48", "fd00:1234::/48"},
		{"fc00::1", "fc00::1"},
		{"2001:4860::/32", "2001:4860::/32"},
	}
	for _, tc := range good {
		got, err := ValidateFirewalldWhitelistTarget(tc.in)
		if err != nil {
			t.Fatalf("expected whitelist target %q allowed, got %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("whitelist target %q: got %q, want %q", tc.in, got, tc.want)
		}
	}

	// Whitelist still rejects catch-all, too-broad, loopback, link-local, multicast, broadcast.
	bad := []string{
		"0.0.0.0/0",
		"::/0",
		"10.0.0.0/7",
		"2001:db8::/31",
		"fc00::/7",
		"127.0.0.1",
		"127.0.0.0/8",
		"::1",
		"169.254.1.1",
		"fe80::1",
		"224.0.0.1",
		"255.255.255.255",
		"::ffff:127.0.0.1",
		"10.0.0.1\n",
	}
	for _, b := range bad {
		if _, err := ValidateFirewalldWhitelistTarget(b); err == nil {
			t.Errorf("expected whitelist target %q to be rejected", b)
		}
	}

	// Note validation (<= 128 bytes, no comma/control chars)
	if _, err := validateFirewalldAllow(mustJSON(t, map[string]any{"target": "10.0.0.1", "note": "office,vpn"})); err == nil {
		t.Fatal("expected comma in whitelist note rejected")
	}
	if _, err := validateFirewalldAllow(mustJSON(t, map[string]any{"target": "10.0.0.1", "note": strings.Repeat("a", 129)})); err == nil {
		t.Fatal("expected >128 byte whitelist note rejected")
	}
	if _, err := validateFirewalldAllow(mustJSON(t, map[string]any{"target": "10.0.0.1", "note": "office-vpn", "force": true})); err != nil {
		t.Fatalf("expected valid whitelist allow to pass: %v", err)
	}
}

func TestExplainSensitiveHeadersAndAuthFile(t *testing.T) {
	cfg := testCfg()
	// Sensitive headers must be rejected from --header argv
	forbidden := []string{
		"Authorization: Bearer secret",
		"proxy-authorization: Basic abc",
		"Cookie: sid=123",
		"X-API-Key: key123",
		"Signature: sig=:abc:",
		"Signature-Input: sig=()",
		"X-LiteHTTPD-EdgeAuth-Token: tok",
	}
	for _, h := range forbidden {
		raw := mustJSON(t, map[string]any{
			"site":    "site001",
			"headers": []string{h},
		})
		if _, err := validateLitehttpdExplain(cfg, raw); err == nil {
			t.Errorf("expected forbidden header %q rejected", h)
		}
	}

	// Too many headers (>16) and total length > 512 rejected
	many := make([]string, 17)
	for i := range many {
		many[i] = "X-Test: ok"
	}
	if _, err := validateLitehttpdExplain(cfg, mustJSON(t, map[string]any{"site": "site001", "headers": many})); err == nil {
		t.Fatal("expected >16 headers rejected")
	}
	big := []string{"X-Long: " + strings.Repeat("a", 510)}
	if _, err := validateLitehttpdExplain(cfg, mustJSON(t, map[string]any{"site": "site001", "headers": big})); err == nil {
		t.Fatal("expected >512 bytes total headers rejected")
	}

	// Valid non-sensitive header + AuthHeader accepted
	rawOK := mustJSON(t, map[string]any{
		"site":           "site001",
		"auth_header":    "Bearer my-edge-token",
		"headers":        []string{"X-Forwarded-Proto: https", "Accept: application/json"},
		"use_bot_bundle": true,
	})
	a, err := validateLitehttpdExplain(cfg, rawOK)
	if err != nil {
		t.Fatalf("expected valid explain args to pass: %v", err)
	}
	if a.AuthHeader != "Bearer my-edge-token" || len(a.Headers) != 2 || !a.UseBotBundle {
		t.Fatalf("unexpected validated args: %+v", a)
	}

	// writeExplainAuthFile creates 0600 file and zeroes/removes on cleanup
	if runtime.GOOS == "linux" {
		stage := filepath.Join(t.TempDir(), "audit-stage")
		p, cleanup, err := writeExplainAuthFile(stage, uint32(os.Getuid()), uint32(os.Getgid()), "Bearer secret-123")
		if err != nil {
			t.Fatalf("writeExplainAuthFile: %v", err)
		}
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat auth file: %v", err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 auth file, got %04o", fi.Mode().Perm())
		}
		b, err := os.ReadFile(p)
		if err != nil || strings.TrimSpace(string(b)) != "Bearer secret-123" {
			t.Fatalf("unexpected auth file content: %q (err=%v)", string(b), err)
		}
		cleanup()
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("expected auth file removed after cleanup, got err=%v", err)
		}
	}
}

func TestEdgeJWTSecretSyncAndWorkerVaultReject(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux-only test")
	}
	tmp := t.TempDir()
	etcDir := filepath.Join(tmp, "etc")
	olsConf := filepath.Join(tmp, "httpd_config.conf")
	cfg := testCfg()
	cfg.litehttpdEtcDir = etcDir
	cfg.olsConfPath = olsConf

	secret := "super-secret-jwt-key-1234567890-abcdef"

	// 0. Short secret (<32 bytes) -> rejected
	if _, err := runLitehttpdEdgeJWTSecretSync(context.Background(), cfg, mustJSON(t, map[string]any{
		"site":      "site001",
		"secret_id": "primary-1",
		"secret":    "too-short-secret-20b",
	})); err == nil || !strings.Contains(err.Error(), "32..4096") {
		t.Fatalf("expected <32B secret rejection, got %v", err)
	}

	// 1. workerVault 1 -> rejected
	if err := os.WriteFile(olsConf, []byte("user nobody\ngroup nogroup\nworkerVault 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rawSync := mustJSON(t, map[string]any{
		"site":      "site001",
		"secret_id": "primary-1",
		"secret":    secret,
	})
	if _, err := runLitehttpdEdgeJWTSecretSync(context.Background(), cfg, rawSync); err == nil || !strings.Contains(err.Error(), "eddsa:pub:") {
		t.Fatalf("expected workerVault rejection mentioning eddsa:pub:, got %v", err)
	}

	// 2. workerVault 0 -> writes 0640 key and returns sha256 without echoing secret
	if err := os.WriteFile(olsConf, []byte("user nobody\ngroup nogroup\nworkerVault 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := runLitehttpdEdgeJWTSecretSync(context.Background(), cfg, rawSync)
	if err != nil {
		t.Fatalf("edge_jwt_secret_sync failed: %v", err)
	}
	sum := sha256.Sum256([]byte(secret))
	wantSHA := hex.EncodeToString(sum[:])
	if res["sha256"] != wantSHA {
		t.Fatalf("expected sha256 %s, got %v", wantSHA, res["sha256"])
	}
	resJSON, _ := json.Marshal(res)
	if strings.Contains(string(resJSON), secret) {
		t.Fatal("response leaked plaintext JWT secret!")
	}
	keyPath := res["path"].(string)
	fi, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat key file: %v", err)
	}
	if fi.Mode().Perm() != 0o640 {
		t.Fatalf("expected 0640 key file, got %04o", fi.Mode().Perm())
	}

	// 3. Delete
	delRes, err := runLitehttpdEdgeJWTSecretDelete(context.Background(), cfg, mustJSON(t, map[string]any{
		"site":      "site001",
		"secret_id": "primary-1",
	}))
	if err != nil || delRes["deleted"] != true {
		t.Fatalf("edge_jwt_secret_delete failed: res=%+v err=%v", delRes, err)
	}
	if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
		t.Fatalf("expected key file deleted, err=%v", err)
	}
}

func TestTouchWorkerVaultStampIfEnabled(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux-only test")
	}
	tmp := t.TempDir()
	conf := filepath.Join(tmp, "httpd_config.conf")
	stamp := filepath.Join(tmp, "worker_vault.conf.stamp")
	cfg := testCfg()
	cfg.olsConfPath = conf

	if err := os.WriteFile(conf, []byte("workerVault 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if touched, err := touchWorkerVaultStampIfEnabled(cfg); err != nil || touched {
		t.Fatalf("expected no touch when workerVault=0, got touched=%v err=%v", touched, err)
	}

	if err := os.WriteFile(conf, []byte("workerVault 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if touched, err := touchWorkerVaultStampIfEnabled(cfg); err != nil || !touched {
		t.Fatalf("expected touch when workerVault=1, got touched=%v err=%v", touched, err)
	}
	if _, err := os.Stat(stamp); err != nil {
		t.Fatalf("expected stamp file created: %v", err)
	}
}

func TestOptimizerAllowsZstdKeys(t *testing.T) {
	content := "enableZstdCompress 1\nzstdCompressLevel 3\nzstdAutoUpdateStatic 1\nzstdStaticCompressLevel 6\n"
	if err := ValidateOptimizerContent("litehttpd", content); err != nil {
		t.Fatalf("expected zstd optimizer keys allowed: %v", err)
	}
}
