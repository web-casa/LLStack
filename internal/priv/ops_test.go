package priv

import (
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testCfg() *runtimeCfg {
	return &runtimeCfg{
		panelUser:  "llstack",
		panelUID:   1001,
		panelGID:   1001,
		quotaFS:     "/",
		quotaFSType: "ext4",
		opTimeout:   30 * time.Second,
		sitesRoot:  "/srv/llstack/sites",
		stageDir:   "/var/lib/llstack/stage",
		nftDir:     "/etc/llstack/nftables",
		cgroupBase: "/sys/fs/cgroup/llstack",
	}
}

// registry'deki op sayısı, ARCHITECTURE §3.2 allowlist'iyle birebir eşleşmeli.
func TestRegistryAllowlist(t *testing.T) {
	reg := newRegistry(testCfg())
	want := []string{
		"priv.ping", "user.create", "user.delete", "user.exists",
		"cgroup.bootstrap", "server.services", "server.action", "cgroup.limits",
		"quota.set",
		"ols.test", "ols.read_bundle", "ols.install_bundle", "ols.remove_bundle", "ols.reload",
		"ols.bootstrap_include",
		"slice.apply", "slice.remove",
		"lsphp.apply", "lsphp.remove",
		"site.prepare", "site.teardown", "cgroup.cleanup",
		"cgroup.read", "site.status", "quota.get", "quota.status",
		"php.detect", "php.install_ini", "php.read_ini",
		"ols.webadmin_credentials",
		"cron.apply", "cron.timer_apply", "cron.timer_remove", "cron.timer_run",
		"node.apply", "node.remove",
		"redis.apply", "redis.remove", "redis.status",
		"site.clone_files",
		"firewall.list", "firewall.rule_add", "firewall.rule_delete",
		"firewall.ssh_port", "firewall.panel_port",
		"optimizer.read", "optimizer.apply",
	}
	if len(reg) != len(want) {
		t.Fatalf("op sayısı beklenmiyor: %d (beklenen %d)", len(reg), len(want))
	}
	for _, op := range want {
		if _, ok := reg[op]; !ok {
			t.Errorf("allowlist op'u eksik: %s", op)
		}
	}
}

// plan'daki TÜM exec bin'leri binPaths haritasından gelmeli.
// Kullanıcı girdisinden binary adı üretilemez (İlke 3).
func assertPlanBins(t *testing.T, p *plan) {
	t.Helper()
	for _, a := range p.actions {
		if a.kind != actExec {
			continue
		}
		allowed := false
		for _, path := range binPaths {
			if a.exec.bin == path {
				allowed = true
				break
			}
		}
		if !allowed {
			t.Errorf("allowlist dışı binary: %s", a.exec.bin)
		}
	}
}

func TestUserCreatePlan(t *testing.T) {
	cfg := testCfg()
	fn := newRegistry(cfg)["user.create"]
	raw, _ := json.Marshal(map[string]any{
		"name": "www-site001",
		"home": "/srv/llstack/sites/site001/home",
	})
	p, data, err := fn(cfg, raw)
	if err != nil {
		t.Fatalf("user.create: %v", err)
	}
	assertPlanBins(t, p)
	if len(p.actions) != 3 {
		t.Fatalf("3 eylem bekleniyordu (mkdir+useradd+chown), %d geldi", len(p.actions))
	}
	if p.actions[0].kind != actMkdir || p.actions[0].mkdir != "/srv/llstack/sites/site001/home" {
		t.Fatal("ilk eylem mkdir(home) olmalı")
	}
	ua := p.actions[1].exec
	if ua.bin != binPaths["useradd"] {
		t.Fatalf("yanlış binary: %s", ua.bin)
	}
	want := []string{"-U", "-d", "/srv/llstack/sites/site001/home", "-s", "/usr/sbin/nologin", "www-site001"}
	if strings.Join(ua.args, "|") != strings.Join(want, "|") {
		t.Fatalf("useradd argümanları: %v (beklenen %v)", ua.args, want)
	}
	if data.(map[string]any)["name"] != "www-site001" {
		t.Fatal("data eksik")
	}
}

func TestUserCreateRejects(t *testing.T) {
	cfg := testCfg()
	fn := newRegistry(cfg)["user.create"]
	bad := []map[string]any{
		{"name": "BAD", "home": "/srv/llstack/sites/site001/home"},                       // büyük harf
		{"name": "../evil", "home": "/srv/llstack/sites/site001/home"},                  // traversal
		{"name": "www-site001", "home": "/etc/passwd"},                                    // home kaçışı
		{"name": "www-site001", "home": "/srv/llstack/sites/site002/home"},              // başka site
		{"name": "www-site001", "home": "/srv/llstack/sites/site001/home", "shell": "/bin/bash"}, // shell yasak
		{"name": "www-site001", "home": "/srv/llstack/sites/site001/home", "extra": 1}, // bilinmeyen alan
	}
	for i, args := range bad {
		raw, _ := json.Marshal(args)
		if _, _, err := fn(cfg, raw); err == nil {
			t.Errorf("durum %d reddedilmedi: %v", i, args)
		}
	}
}

func TestUserExistsNoExec(t *testing.T) {
	cfg := testCfg()
	fn := newRegistry(cfg)["user.exists"]
	raw, _ := json.Marshal(map[string]any{"name": "kesinlikle-yok-xyz123"})
	p, data, err := fn(cfg, raw)
	if err != nil {
		t.Fatalf("user.exists: %v", err)
	}
	if len(p.actions) != 0 {
		t.Fatal("user.exists exec üretmemeli")
	}
	if data.(map[string]any)["exists"] != false {
		t.Fatal("olmayan kullanıcı exists=false olmalı")
	}
}

func TestCgroupLimitsPlan(t *testing.T) {
	cfg := testCfg()
	fn := newRegistry(cfg)["cgroup.limits"]
	raw, _ := json.Marshal(map[string]any{
		"site": "site001", "cpu_max": "50000", "memory_max": 268435456, "memory_high": 134217728, "pids_max": 512,
	})
	p, _, err := fn(cfg, raw)
	if err != nil {
		t.Fatalf("cgroup.limits: %v", err)
	}
	dir := path.Join(cfg.cgroupBase, "sites", "site001")
	if p.actions[0].kind != actMkdir || p.actions[0].mkdir != dir {
		t.Fatal("ilk eylem mkdir(site cgroup) olmalı")
	}
	got := map[string]string{}
	for _, a := range p.actions[1:] {
		if a.kind != actWrite {
			t.Fatalf("yazma dışı eylem: %d", a.kind)
		}
		got[a.write.path] = a.write.content
	}
	if got[path.Join(dir, "cpu.max")] != "50000 100000" {
		t.Errorf("cpu.max: %q", got[path.Join(dir, "cpu.max")])
	}
	if got[path.Join(dir, "memory.max")] != "268435456" {
		t.Errorf("memory.max: %q", got[path.Join(dir, "memory.max")])
	}
	if got[path.Join(dir, "pids.max")] != "512" {
		t.Errorf("pids.max: %q", got[path.Join(dir, "pids.max")])
	}
}

func TestCgroupLimitsRejects(t *testing.T) {
	cfg := testCfg()
	fn := newRegistry(cfg)["cgroup.limits"]
	bad := []map[string]any{
		{"site": "../x"},
		{"site": "site001", "cpu_max": "rm -rf"},
		{"site": "site001", "memory_max": 1024},                       // 8 MiB altı
		{"site": "site001", "memory_max": 1 << 41},                    // 1 TiB üstü
		{"site": "site001", "memory_max": 100, "memory_high": 200},    // high > max
		{"site": "site001", "pids_max": 1},                            // 16 altı
		{"site": "site001", "memory_max": -5},                         // negatif
	}
	for i, args := range bad {
		raw, _ := json.Marshal(args)
		if _, _, err := fn(cfg, raw); err == nil {
			t.Errorf("durum %d reddedilmedi: %v", i, args)
		}
	}
}

func TestQuotaSetPlan(t *testing.T) {
	cfg := testCfg()
	fn := newRegistry(cfg)["quota.set"]
	raw, _ := json.Marshal(map[string]any{"user": "www-site001", "disk_mb": 5120, "inodes": 200000})
	p, _, err := fn(cfg, raw)
	if err != nil {
		t.Fatalf("quota.set: %v", err)
	}
	assertPlanBins(t, p)
	ex := p.actions[0].exec
	if ex.bin != binPaths["setquota"] {
		t.Fatalf("yanlış binary: %s", ex.bin)
	}
	// ext4 blokları 1 KiB: 5120 MiB = 5242880 blok.
	want := []string{"-u", "www-site001", "5242880", "5242880", "200000", "200000", "/"}
	if strings.Join(ex.args, "|") != strings.Join(want, "|") {
		t.Fatalf("setquota argümanları: %v (beklenen %v)", ex.args, want)
	}
}

func TestDeprecatedDangerousOpsRemoved(t *testing.T) {
	reg := newRegistry(testCfg())
	for _, op := range []string{"sshd.install_config", "firewall.apply", "logrotate.install_config"} {
		if _, ok := reg[op]; ok {
			t.Errorf("deprecated dangerous op %q must NOT be registered", op)
		}
	}
}

// OLS bundle doğrulaması: site/dosya adı/NUL/oversize/tekrar/mode redleri.
func TestOlsBundleValidation(t *testing.T) {
	cfg := testCfg()
	fn := newRegistry(cfg)["ols.install_bundle"]
	ok := map[string]any{"name": "vhconf.conf", "content": "# vhost"}
	bad := []map[string]any{
		{"site": "../x", "files": []map[string]any{ok}},
		{"site": "site001", "files": []map[string]any{}},
		{"site": "site001", "files": []map[string]any{{"name": "evil.sh", "content": "# x"}}},
		{"site": "site001", "files": []map[string]any{{"name": "vhconf.conf", "content": "# a\x00b"}}},
		{"site": "site001", "files": []map[string]any{{"name": "vhconf.conf", "content": strings.Repeat("#", olsBundleContentLimit+1)}}},
		{"site": "site001", "files": []map[string]any{ok, {"name": "vhconf.conf", "content": "# dup"}}},
		{"site": "site001", "files": []map[string]any{{"name": "vhconf.conf", "content": "# x", "mode": 0o777}}},
	}
	for i, args := range bad {
		raw, _ := json.Marshal(args)
		if _, _, err := fn(cfg, raw); err == nil {
			t.Errorf("ols bundle durumu %d reddedilmedi", i)
		}
	}
	// Geçerli bundle: write eylemleri doğru hedefe, mode varsayılan 0644.
	raw, _ := json.Marshal(map[string]any{"site": "site001", "files": []map[string]any{ok}})
	p, _, err := fn(cfg, raw)
	if err != nil {
		t.Fatalf("geçerli bundle reddedildi: %v", err)
	}
	if p.actions[0].kind != actMkdir {
		t.Fatal("ilk eylem mkdir olmalı")
	}
	w := p.actions[1].write
	if w.path != "/usr/local/lsws/conf/vhosts/site001/vhconf.conf" || w.mode != 0o644 {
		t.Fatalf("write hedefi/mode hatalı: %s %v", w.path, w.mode)
	}
}

// site.prepare/teardown değişmezi: user www-<site> olmalı; teardown
// RemoveAll'ı yalnızca TAM site köküne uygular.
func TestSitePrepareTeardownValidation(t *testing.T) {
	cfg := testCfg()
	prep := newRegistry(cfg)["site.prepare"]
	tear := newRegistry(cfg)["site.teardown"]

	if _, _, err := prep(cfg, mustJSON(t, map[string]any{"site": "site001", "user": "www-site002"})); err == nil {
		t.Error("user değişmezi ihlali kabul edildi")
	}
	if _, _, err := prep(cfg, mustJSON(t, map[string]any{"site": "../x", "user": "www-../x"})); err == nil {
		t.Error("geçersiz site kabul edildi")
	}
	p, _, err := prep(cfg, mustJSON(t, map[string]any{"site": "site001", "user": "www-site001"}))
	if err != nil {
		t.Fatalf("geçerli prepare reddedildi: %v", err)
	}
	if p.actions[0].kind != actMkdir || p.actions[0].mkdir != "/srv/llstack/sites/site001/logs" {
		t.Fatal("ilk eylem mkdir(logs) olmalı")
	}
	if p.actions[1].mkdirMode != 0o700 {
		t.Errorf("tmp 0700 olmalı, %o geldi", p.actions[1].mkdirMode)
	}

	pt, _, err := tear(cfg, mustJSON(t, map[string]any{"site": "site001", "user": "www-site001"}))
	if err != nil {
		t.Fatalf("geçerli teardown reddedildi: %v", err)
	}
	last := pt.actions[len(pt.actions)-1]
	if last.kind != actRemoveAll || last.removeAll != "/srv/llstack/sites/site001" {
		t.Fatalf("teardown TAM site kökünü hedeflemeli: %+v", last)
	}
	assertPlanBins(t, pt)
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Okuma op'ları (drift): eksik kaynaklar sessizce boş döner, exec üretmez.
func TestReadOps(t *testing.T) {
	cfg := testCfg()
	reg := newRegistry(cfg)

	// cgroup.read: Windows'ta /sys/fs/cgroup yok → values boş; exec yok.
	p, data, err := reg["cgroup.read"](cfg, mustJSON(t, map[string]any{"site": "site001"}))
	if err != nil {
		t.Fatalf("cgroup.read: %v", err)
	}
	if len(p.actions) != 0 {
		t.Fatal("cgroup.read exec üretmemeli")
	}
	if len(data.(map[string]any)["values"].(map[string]any)) != 0 {
		t.Fatalf("eksik dosyalarda values boş olmalı: %v", data)
	}

	// site.status: dizinler yok → exists:false.
	_, data, err = reg["site.status"](cfg, mustJSON(t, map[string]any{"site": "site001", "user": "www-site001"}))
	if err != nil {
		t.Fatalf("site.status: %v", err)
	}
	dirs := data.(map[string]any)["dirs"].(map[string]any)
	if dirs["home"].(map[string]any)["exists"] != false {
		t.Fatalf("eksik home exists:true dönmemeli: %v", dirs)
	}

	// quota.get: non-root Linux or quota-disabled FS returns available:false (not an error).
	_, data, err = reg["quota.get"](cfg, mustJSON(t, map[string]any{"user": "root"}))
	if err != nil {
		t.Fatalf("quota.get: %v", err)
	}
	if data.(map[string]any)["available"] != false {
		t.Fatalf("quota kullanılamaz durumda available:false olmalı: %v", data)
	}

	// site.status user değişmezi.
	if _, _, err := reg["site.status"](cfg, mustJSON(t, map[string]any{"site": "site001", "user": "www-site999"})); err == nil {
		t.Fatal("site.status user değişmezi ihlali kabul edildi")
	}
}

// php.install_ini: satır biçimi sıkı doğrulamalı; şüpheli içerik reddedilmeli.
func TestPHPIniValidation(t *testing.T) {
	cfg := testCfg()
	fn := newRegistry(cfg)["php.install_ini"]

	good := "# yorum\nmemory_limit = 256M\nsession.gc_maxlifetime = 1440\n"
	p, _, err := fn(cfg, mustJSON(t, map[string]any{"site": "site001", "content": good}))
	if err != nil {
		t.Fatalf("geçerli ini reddedildi: %v", err)
	}
	if p.actions[0].kind != actMkdir || p.actions[0].mkdir != "/srv/llstack/sites/site001/conf" {
		t.Fatal("ilk eylem mkdir(conf) olmalı")
	}
	if p.actions[1].write.path != "/srv/llstack/sites/site001/conf/php.ini" {
		t.Fatalf("hedef yanlış: %s", p.actions[1].write.path)
	}

	bad := []string{
		"rm -rf /tmp\n",
		"system('id')\n",
		"memory_limit = 256M; rm -rf /\n",
		"memory_limit=256M\n\x00",
		"key\n",
		strings.Repeat("#", phpIniLimit+1),
	}
	for i, c := range bad {
		if _, _, err := fn(cfg, mustJSON(t, map[string]any{"site": "site001", "content": c})); err == nil {
			t.Errorf("şüpheli ini içeriği %d kabul edildi: %q", i, c)
		}
	}
}

// Her op'un mutlu-yol planı bin allowlist'ine uygun olmalı.
func TestAllOpsHappyPathBins(t *testing.T) {
	cfg := testCfg()
	cfg.redisServerBin = "/usr/bin/valkey-server"
	reg := newRegistry(cfg)
	happy := map[string]map[string]any{
		"priv.ping":                 {},
		"user.create":               {"name": "www-site001", "home": "/srv/llstack/sites/site001/home"},
		"user.delete":               {"name": "www-site001"},
		"user.exists":               {"name": "www-site001"},
		"cgroup.bootstrap":          {},
		"cgroup.limits":             {"site": "site001", "cpu_max": "max"},
		"quota.set":                 {"user": "www-site001", "disk_mb": 1024},
		"ols.test":                  {},
		"ols.read_bundle":           {"site": "site001"},
		"ols.install_bundle":        {"site": "site001", "files": []map[string]any{{"name": "vhconf.conf", "content": "# test"}}},
		"ols.remove_bundle":         {"site": "site001", "names": []string{"vhconf.conf"}},
		"ols.reload":                {},
		"slice.apply":               {"site": "site001", "cpu_max": "50000", "memory_max": 268435456, "pids_max": 128},
		"slice.remove":              {"site": "site001"},
		"lsphp.apply":               {"site": "site001", "php_version": "8.5"},
		"lsphp.remove":              {"site": "site001"},
		"site.prepare":              {"site": "site001", "user": "www-site001"},
		"site.teardown":             {"site": "site001", "user": "www-site001"},
		"cgroup.cleanup":            {"site": "site001"},
		"cgroup.read":               {"site": "site001"},
		"site.status":               {"site": "site001", "user": "www-site001"},
		"quota.get":                 {"user": "root"},
		"quota.status":              {},
		"php.detect":                {},
		"php.install_ini":           {"site": "site001", "content": "memory_limit = 256M\n"},
		"php.read_ini":              {"site": "site001"},
		"ols.webadmin_credentials":  {"username": "admin-abc", "password": "güçlü-parola-123"},
		"node.apply": {
			"site":           "site001",
			"app_id":         "app01",
			"app_name":       "my-api",
			"app_path":       "/api",
			"startup_script": "npm start",
			"port":           29000,
			"node_version":   "24",
			"env_vars":       map[string]string{"NODE_ENV": "production"},
		},
		"node.remove": {"site": "site001", "app_id": "app01"},
		"cron.timer_apply": {"site": "site001", "job_id": 1, "schedule": "*/5 * * * *", "command": "/usr/bin/true", "enabled": true},
		"cron.timer_remove": {"site": "site001", "job_id": 1},
		"cron.timer_run": {"site": "site001", "job_id": 1},
		"redis.apply": {"site": "site001", "max_memory_mb": 128, "password": "ValidRedisPass_12345"},
		"redis.remove": {"site": "site001"},
		"redis.status": {"site": "site001"},
		"firewall.ssh_port": {"new_port": 2222, "old_port": 22},
	}
	for op, args := range happy {
		raw, _ := json.Marshal(args)
		p, _, err := reg[op](cfg, raw)
		if err != nil {
			t.Errorf("%s mutlu yol: %v", op, err)
			continue
		}
		assertPlanBins(t, p)
	}
}

func TestNodeApplyHardenedAndRejectsInjection(t *testing.T) {
	cfg := testCfg()
	fn := newRegistry(cfg)["node.apply"]

	bad := []map[string]any{
		// Raw unit content field must be rejected by strictDecode
		{"site": "site001", "app_id": "app01", "content": "[Service]\nUser=root\n"},
		// Newline injection in app_name / startup_script / env value
		{"site": "site001", "app_id": "app01", "app_name": "api\nUser=root", "app_path": "/", "startup_script": "npm start", "port": 3000, "node_version": "24"},
		{"site": "site001", "app_id": "app01", "app_name": "api", "app_path": "/", "startup_script": "npm start\nExecStart=/bin/sh", "port": 3000, "node_version": "24"},
		{"site": "site001", "app_id": "app01", "app_name": "api", "app_path": "/", "startup_script": "npm start; id", "port": 3000, "node_version": "24"},
		{"site": "site001", "app_id": "app01", "app_name": "api", "app_path": "/", "startup_script": "npm start", "port": 3000, "node_version": "24", "env_vars": map[string]string{"LD_PRELOAD": "/tmp/evil.so"}},
		{"site": "site001", "app_id": "app01", "app_name": "api", "app_path": "/", "startup_script": "npm start", "port": 3000, "node_version": "24", "env_vars": map[string]string{"FOO": "bar\nUser=root"}},
		{"site": "site001", "app_id": "app01", "app_name": "api", "app_path": "/../../etc", "startup_script": "npm start", "port": 3000, "node_version": "24"},
		{"site": "site001", "app_id": "app01", "app_name": "api", "app_path": "/", "startup_script": "npm start", "port": 80, "node_version": "24"},
		// Ports outside dedicated 29000..29999 range (including 3000, 8080, 3306) and spaces in app_name must be rejected.
		{"site": "site001", "app_id": "app01", "app_name": "api", "app_path": "/", "startup_script": "npm start", "port": 3000, "node_version": "24"},
		{"site": "site001", "app_id": "app01", "app_name": "api", "app_path": "/", "startup_script": "npm start", "port": 8080, "node_version": "24"},
		{"site": "site001", "app_id": "app01", "app_name": "My App", "app_path": "/", "startup_script": "npm start", "port": 29001, "node_version": "24"},
	}
	for i, args := range bad {
		if _, _, err := fn(cfg, mustJSON(t, args)); err == nil {
			t.Errorf("injection/invalid case %d was NOT rejected: %v", i, args)
		}
	}

	p, _, err := fn(cfg, mustJSON(t, map[string]any{
		"site": "site001", "app_id": "app01", "app_name": "web",
		"app_path": "/app", "startup_script": "npm run start", "port": 29001,
		"node_version": "24", "env_vars": map[string]string{"NODE_ENV": "production"},
	}))
	if err != nil {
		t.Fatalf("valid node.apply rejected: %v", err)
	}
	assertPlanBins(t, p)
	if p.actions[0].kind != actWrite || p.actions[0].write.path != "/etc/systemd/system/llstack-node-site001-app01.service" {
		t.Fatalf("unexpected service path: %+v", p.actions[0])
	}
	unit := p.actions[0].write.content
	for _, want := range []string{
		"User=www-site001\n",
		"Group=www-site001\n",
		"WorkingDirectory=/srv/llstack/sites/site001/home/app\n",
		"NoNewPrivileges=yes\n",
		"PrivateTmp=yes\n",
		"PrivateDevices=yes\n",
		"Slice=llstack-site-site001.slice\n",
		"ProtectSystem=strict\n",
		"IPAddressDeny=any\n",
		"IPAddressAllow=127.0.0.1/32\n",
		"Environment=HOST=127.0.0.1\n",
		`Environment="NODE_ENV=production"`,
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("unit missing %q:\n%s", want, unit)
		}
	}
}

func TestSSHPortChangeUsesValidatedDropIn(t *testing.T) {
	cfg := testCfg()
	fn := newRegistry(cfg)["firewall.ssh_port"]
	p, _, err := fn(cfg, mustJSON(t, map[string]any{"new_port": 2222, "old_port": 22}))
	if err != nil {
		t.Fatalf("firewall.ssh_port: %v", err)
	}
	assertPlanBins(t, p)
	sshdTestIdx, copyIdx, reloadIdx := -1, -1, -1
	for i, a := range p.actions {
		if a.kind == actWrite && a.write.path == "/etc/ssh/sshd_config" {
			t.Fatal("must NEVER overwrite /etc/ssh/sshd_config directly")
		}
		if a.kind == actExec && a.exec.bin == binPaths["sshd"] {
			sshdTestIdx = i
		}
		if a.kind == actCopy && a.copy.dst == "/etc/ssh/sshd_config.d/90-llstack-port.conf" {
			copyIdx = i
		}
		if a.kind == actExec && a.exec.bin == binPaths["systemctl"] {
			reloadIdx = i
		}
	}
	if sshdTestIdx < 0 || copyIdx < 0 || reloadIdx < 0 {
		t.Fatalf("missing required steps (test=%d copy=%d reload=%d)", sshdTestIdx, copyIdx, reloadIdx)
	}
	if !(sshdTestIdx < copyIdx && copyIdx < reloadIdx) {
		t.Fatalf("wrong order: sshd -t (%d) must run before copy (%d) before reload (%d)", sshdTestIdx, copyIdx, reloadIdx)
	}
}

func TestSliceApplyPlanAndHyphenEscaping(t *testing.T) {
	cfg := testCfg()
	fn := newRegistry(cfg)["slice.apply"]

	p, data, err := fn(cfg, mustJSON(t, map[string]any{
		"site": "my-blog", "cpu_max": "50000", "memory_max": 268435456, "memory_high": 134217728, "pids_max": 256,
	}))
	if err != nil {
		t.Fatalf("slice.apply: %v", err)
	}
	assertPlanBins(t, p)
	if data.(map[string]any)["slice"] != "llstack-site-my_blog.slice" {
		t.Fatalf("unexpected slice name: %v", data)
	}
	if p.actions[0].kind != actWrite || p.actions[0].write.path != "/etc/systemd/system/llstack-site-my_blog.slice" {
		t.Fatalf("unexpected slice path: %+v", p.actions[0])
	}
	unit := p.actions[0].write.content
	if strings.Contains(unit, "Slice=") {
		t.Fatalf("systemd .slice unit must not contain Slice= key:\n%s", unit)
	}
	for _, want := range []string{"CPUQuota=50%\n", "MemoryMax=268435456\n", "MemoryHigh=134217728\n", "TasksMax=256\n"} {
		if !strings.Contains(unit, want) {
			t.Errorf("slice unit missing %q:\n%s", want, unit)
		}
	}

	// Reject out-of-bounds / invalid site
	for _, bad := range []map[string]any{
		{"site": "bad_underscore"},
		{"site": "site001", "memory_max": 1024},
		{"site": "site001", "memory_max": 100 << 20, "memory_high": 200 << 20},
		{"site": "site001", "pids_max": 4},
	} {
		if _, _, err := fn(cfg, mustJSON(t, bad)); err == nil {
			t.Errorf("invalid slice.apply accepted: %v", bad)
		}
	}
}

func TestLsphpApplyPlanAndRegistryBinding(t *testing.T) {
	tmp := t.TempDir()
	olsConf := filepath.Join(tmp, "httpd_config.conf")
	if err := os.WriteFile(olsConf, []byte("user nobody\ngroup nogroup\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	regStore, err := loadSiteRegistry(filepath.Join(tmp, "priv-registry.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := regStore.Upsert(SiteRegistryEntry{SiteID: "my-blog", LinuxUser: "www-my-blog", HomeDir: "/srv/llstack/sites/my-blog/home"}); err != nil {
		t.Fatal(err)
	}

	cfg := testCfg()
	cfg.olsConfPath = olsConf
	cfg.registry = regStore

	fn := newRegistry(cfg)["lsphp.apply"]
	p, data, err := fn(cfg, mustJSON(t, map[string]any{"site": "my-blog", "php_version": "8.5", "children": 12}))
	if err != nil {
		t.Fatalf("lsphp.apply: %v", err)
	}
	assertPlanBins(t, p)
	if data.(map[string]any)["slice"] != "llstack-site-my_blog.slice" {
		t.Fatalf("unexpected slice: %v", data)
	}
	var dropIn string
	for _, a := range p.actions {
		if a.kind == actWrite && strings.HasSuffix(a.write.path, "10-llstack.conf") {
			dropIn = a.write.content
		}
	}
	for _, want := range []string{
		"User=www-my-blog\n",
		"Group=www-my-blog\n",
		"Slice=llstack-site-my_blog.slice\n",
		"RuntimeDirectory=llstack/lsphp/my-blog\n",
		"Environment=PHP_LSAPI_CHILDREN=12\n",
		"ExecStartPost=+/usr/bin/llstack-priv lsphp-sock-ready --site my-blog --group nogroup\n",
	} {
		if !strings.Contains(dropIn, want) {
			t.Errorf("lsphp drop-in missing %q:\n%s", want, dropIn)
		}
	}

	// Tampered registry binding must be rejected
	if err := regStore.Upsert(SiteRegistryEntry{SiteID: "hijack", LinuxUser: "www-other"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := fn(cfg, mustJSON(t, map[string]any{"site": "hijack", "php_version": "8.5"})); err == nil {
		t.Fatal("lsphp.apply accepted mismatched registry binding")
	}
}

func TestFirewallCmdRulesAndProtectedPorts(t *testing.T) {
	cfg := testCfg()
	reg := newRegistry(cfg)

	p, _, err := reg["firewall.rule_add"](cfg, mustJSON(t, map[string]any{"port": 8080, "proto": "tcp", "comment": "app"}))
	if err != nil {
		t.Fatalf("firewall.rule_add: %v", err)
	}
	assertPlanBins(t, p)
	if len(p.actions) != 2 || p.actions[0].exec.bin != binPaths["firewall-cmd"] {
		t.Fatalf("expected permanent + runtime firewall-cmd actions, got %+v", p.actions)
	}

	// Protected ports 22, 80, 443 cannot be deleted
	for _, port := range []int{22, 80, 443} {
		if _, _, err := reg["firewall.rule_delete"](cfg, mustJSON(t, map[string]any{"port": port, "proto": "tcp"})); err == nil {
			t.Errorf("protected port %d deletion was NOT rejected", port)
		}
	}
}

func TestOlsBootstrapIncludeIdempotent(t *testing.T) {
	tmp := t.TempDir()
	olsConf := filepath.Join(tmp, "httpd_config.conf")
	if err := os.WriteFile(olsConf, []byte("serverName test\nuser nobody\ngroup nobody\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := testCfg()
	cfg.olsConfPath = olsConf
	fn := newRegistry(cfg)["ols.bootstrap_include"]

	p, data, err := fn(cfg, mustJSON(t, map[string]any{}))
	if err != nil {
		t.Fatalf("ols.bootstrap_include: %v", err)
	}
	assertPlanBins(t, p)
	if data.(map[string]any)["changed"] != true {
		t.Fatalf("expected changed=true")
	}
	written := p.actions[1].write.content
	if !strings.Contains(written, "include /usr/local/lsws/conf/vhosts/*/main.conf") || !strings.Contains(written, "module litehttpd_htaccess") {
		t.Fatalf("missing include or litehttpd_htaccess module:\n%s", written)
	}

	// Write the rendered file back and verify second call is a no-op
	if err := os.WriteFile(olsConf, []byte(written), 0o644); err != nil {
		t.Fatal(err)
	}
	p2, data2, err := fn(cfg, mustJSON(t, map[string]any{}))
	if err != nil {
		t.Fatalf("second ols.bootstrap_include: %v", err)
	}
	if data2.(map[string]any)["changed"] != false || len(p2.actions) != 0 {
		t.Fatalf("expected idempotent no-op, got changed=%v actions=%d", data2.(map[string]any)["changed"], len(p2.actions))
	}
}

func TestProtocolV2VersionValidation(t *testing.T) {
	if _, err := decodeRequest(strings.NewReader(`{"version":99,"op":"priv.ping"}` + "\n")); err == nil {
		t.Fatal("unsupported protocol version was accepted")
	}
	req, err := decodeRequest(strings.NewReader(`{"version":2,"op":"priv.ping","idempotency_key":"k1"}` + "\n"))
	if err != nil {
		t.Fatalf("valid v2 request rejected: %v", err)
	}
	if req.Version != ProtocolVersion || req.IdempotencyKey != "k1" {
		t.Fatalf("unexpected decoded request: %+v", req)
	}
}

func TestUserDeleteAndQuotaSetRejectSystemUsers(t *testing.T) {
	cfg := testCfg()
	reg := newRegistry(cfg)
	for _, bad := range []string{"root", "llstack", "sshd", "nobody", "www-../evil"} {
		if _, _, err := reg["user.delete"](cfg, mustJSON(t, map[string]any{"name": bad})); err == nil {
			t.Errorf("user.delete accepted non-site user %q", bad)
		}
		if _, _, err := reg["quota.set"](cfg, mustJSON(t, map[string]any{"user": bad, "disk_mb": 100})); err == nil {
			t.Errorf("quota.set accepted non-site user %q", bad)
		}
	}
}

func TestOlsBootstrapIncludeIgnoresCommentedInclude(t *testing.T) {
	tmp := t.TempDir()
	olsConf := filepath.Join(tmp, "httpd_config.conf")
	if err := os.WriteFile(olsConf, []byte("# include /usr/local/lsws/conf/vhosts/*/main.conf\nuser nobody\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := testCfg()
	cfg.olsConfPath = olsConf
	p, data, err := newRegistry(cfg)["ols.bootstrap_include"](cfg, mustJSON(t, map[string]any{}))
	if err != nil {
		t.Fatal(err)
	}
	if data.(map[string]any)["changed"] != true || len(p.actions) == 0 {
		t.Fatalf("commented include line was falsely treated as active")
	}
}

func TestSitePrepareKeepsSiteRootAndConfOwnedByRoot(t *testing.T) {
	cfg := testCfg()
	p, _, err := newRegistry(cfg)["site.prepare"](cfg, mustJSON(t, map[string]any{"site": "site001", "user": "www-site001"}))
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range p.actions {
		if a.kind == actExec && a.exec.bin == binPaths["chown"] {
			joined := strings.Join(a.exec.args, " ")
			if strings.Contains(joined, "www-site001:www-site001 /srv/llstack/sites/site001") && !strings.HasSuffix(joined, "/tmp") {
				t.Fatalf("site root or conf must remain root-owned, got chown %s", joined)
			}
		}
	}
}
