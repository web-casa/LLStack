// ops.go: op kayıt defteri ve doğrulama/planlama mantığı.
// ÇAPRAZ PLATFORM: bu dosyada hiçbir komut yürütülmez, yalnızca plan üretilir.
// Yürütme exec_linux.go'dadır ve yalnızca Linux'ta derlenir.
package priv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// NOT: Yol doğrulaması bilinçli olarak `path` (POSIX) paketiyle yapılır —
// helper yalnızca Linux'ta yürütülür ve Linux yol semantiği platformdan
// bağımsız doğrulanmalıdır. Gerçek dosya işlemleri (exec_linux.go)
// `filepath` kullanır ve zaten yalnızca Linux'ta derlenir.

// runtimeCfg holds helper constants configured from CLI flags.
type runtimeCfg struct {
	panelUser   string
	panelUID    uint32
	panelGID    uint32
	quotaFS     string
	quotaFSType string // optional test override ("xfs" | "ext4"); empty = auto-detect via /proc/self/mountinfo
	opTimeout   time.Duration
	sitesRoot   string
	stageDir    string
	panelTmpDir string
	nftDir      string
	cgroupBase  string
	systemdDir     string
	lsphpRunDir    string
	redisRunDir    string
	redisServerBin string
	olsConfPath     string
	llstackBin      string
	optimizerRoot   string // optional test root prefix; empty = "/"
	litehttpdEtcDir string // optional test override; empty = "/etc/litehttpd"
	metricsShmPath  string // optional test override; empty = "/run/litehttpd/metrics.shm"
	rtreportDir     string // optional test override; empty = "/tmp/lshttpd"
	globalLockPath  string // optional test override; empty = "/run/llstack/ols-global-conf.lock"
	registry        *siteRegistry
}

func (c *runtimeCfg) getLitehttpdEtcDir() string {
	if c.litehttpdEtcDir != "" {
		return c.litehttpdEtcDir
	}
	return "/etc/litehttpd"
}

func (c *runtimeCfg) getLitehttpdMetricsShmPath() string {
	if c != nil && c.metricsShmPath != "" {
		return c.metricsShmPath
	}
	return litehttpdMetricsShmPath
}

func (c *runtimeCfg) getRTReportDir() string {
	if c != nil && c.rtreportDir != "" {
		return c.rtreportDir
	}
	return DefaultRTReportDir
}

func (c *runtimeCfg) getGlobalConfLockPath() string {
	if c != nil && c.globalLockPath != "" {
		return c.globalLockPath
	}
	return defaultGlobalConfLockPath
}

func (c *runtimeCfg) getSystemdDir() string {
	if c.systemdDir != "" {
		return c.systemdDir
	}
	return "/etc/systemd/system"
}

func (c *runtimeCfg) getLsphpRunDir() string {
	if c.lsphpRunDir != "" {
		return c.lsphpRunDir
	}
	return "/run/llstack/lsphp"
}

func (c *runtimeCfg) getOLSConfPath() string {
	if c.olsConfPath != "" {
		return c.olsConfPath
	}
	return defaultOLSConfPath
}

func (c *runtimeCfg) getLLStackPrivBin() string {
	if c.llstackBin != "" {
		return c.llstackBin
	}
	return "/usr/bin/llstack-priv"
}

// binPaths is the ONLY set of executables llstack-priv is ever allowed to run.
var binPaths = map[string]string{
	"useradd":      "/usr/sbin/useradd",
	"userdel":      "/usr/sbin/userdel",
	"chown":        "/usr/bin/chown",
	"chmod":        "/usr/bin/chmod",
	"nft":          "/usr/sbin/nft",
	"firewall-cmd": "/usr/bin/firewall-cmd",
	"sshd":         "/usr/sbin/sshd",
	"logrotate":    "/usr/sbin/logrotate",
	"systemctl":    "/usr/bin/systemctl",
	"setquota":     "/usr/sbin/setquota",
	"xfs_quota":    "/usr/sbin/xfs_quota",
	"rsync":        "/usr/bin/rsync",
	"lswsctrl":     "/usr/local/lsws/bin/lswsctrl",
	"lshttpd":      "/usr/local/lsws/bin/lshttpd",
	"gpasswd":      "/usr/bin/gpasswd",
	"restorecon":   "/usr/sbin/restorecon",
}

func bin(name string) (string, error) {
	p, ok := binPaths[name]
	if !ok {
		return "", fmt.Errorf("izin verilmeyen binary: %q", name)
	}
	return p, nil
}

// Doğrulama kalıpları.
var (
	reUserName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	reSiteID   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	reFileName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	reCPUValue = regexp.MustCompile(`^[0-9]{1,16}$`)
)

// allowedShells: site kullanıcılarına shell verilmez (İlke/§11.2).
var allowedShells = map[string]struct{}{
	"/usr/sbin/nologin": {},
	"/bin/false":        {},
}

// Sınır sabitleri (titiz aralık kontrolleri).
const (
	minMemoryBytes = 8 << 20 // 8 MiB
	maxMemoryBytes = 1 << 40 // 1 TiB
	minPIDs        = 16
	maxPIDs        = 1 << 22 // ~4.2M
	minDiskMB      = 1
	maxDiskMB      = 10_000_000 // ~10 TiB
	minInodes      = 100
	maxInodes      = 1_000_000_000
)

// cleanUnder, path'in base altında kaldığını doğrular ve temizlenmiş hâlini döndürür.
func cleanUnder(base, p string) (string, error) {
	if !path.IsAbs(p) {
		return "", errors.New("mutlak yol gerekli")
	}
	clean := path.Clean(p)
	baseClean := path.Clean(base)
	if clean == baseClean || strings.HasPrefix(clean, baseClean+"/") {
		return clean, nil
	}
	return "", errors.New("izin verilen dizin dışına çıkış")
}

// strictDecode, bilinmeyen alanları ve artık veriyi reddeden JSON çözümleme.
func strictDecode(raw json.RawMessage, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("args'ta artık veri var")
	}
	return nil
}

// Plan modeli: yürütülecek eylemlerin sıralı listesi.
type actionKind int

const (
	actMkdir actionKind = iota
	actWrite
	actCopy
	actRemove
	actRemoveAll
	actExec
)

type action struct {
	kind      actionKind
	mkdir     string
	mkdirMode os.FileMode
	write     fileWrite
	copy      fileCopy
	remove    string
	removeAll string
	exec      execSpec
}

type fileWrite struct {
	path    string
	content string
	mode    os.FileMode
}

type fileCopy struct {
	src  string
	dst  string
	mode os.FileMode
}

type execSpec struct {
	bin   string
	args  []string
	stdin string // stdin'e yazılacak metin
	// tolerateWarn: çıkış kodu != 0 ama çıktıda "[ERROR]" YOKSA başarılı
	// say (lshttpd -t yalnızca WARN içeren sağlıklı config'de 1 döner).
	tolerateWarn bool
	// ignoreErr: best-effort cleanup command (e.g. stopping a non-existent unit).
	ignoreErr bool
	// failOnOutput: fail-closed when a tool (notably xfs_quota -x -c "limit ...") prints
	// error diagnostics to stdout/stderr while still returning exit code 0.
	failOnOutput bool
}

type plan struct {
	actions []action
}

func (p *plan) mkdir(path string) { p.mkdirMode(path, 0o755) }
func (p *plan) mkdirMode(path string, mode os.FileMode) {
	p.actions = append(p.actions, action{kind: actMkdir, mkdir: path, mkdirMode: mode})
}
func (p *plan) write(f fileWrite) { p.actions = append(p.actions, action{kind: actWrite, write: f}) }
func (p *plan) copy(c fileCopy)   { p.actions = append(p.actions, action{kind: actCopy, copy: c}) }
func (p *plan) remove(path string) {
	p.actions = append(p.actions, action{kind: actRemove, remove: path})
}
func (p *plan) removeAll(path string) {
	p.actions = append(p.actions, action{kind: actRemoveAll, removeAll: path})
}
func (p *plan) exec(bin string, args ...string) {
	p.actions = append(p.actions, action{kind: actExec, exec: execSpec{bin: bin, args: args}})
}
func (p *plan) execBestEffort(bin string, args ...string) {
	p.actions = append(p.actions, action{kind: actExec, exec: execSpec{bin: bin, args: args, ignoreErr: true}})
}
func (p *plan) execRequireEmptyOutput(bin string, args ...string) {
	p.actions = append(p.actions, action{kind: actExec, exec: execSpec{bin: bin, args: args, failOnOutput: true}})
}

// siteSliceName maps a validated siteID (^[a-z0-9][a-z0-9-]{0,31}$) to its
// systemd slice unit under llstack-site.slice -> llstack.slice.
// Hyphens inside siteID are mapped to underscores (strictly injective because
// siteID never allows '_') so systemd does not treat them as nested slices.
func siteSliceName(siteID string) string {
	return "llstack-site-" + strings.ReplaceAll(siteID, "-", "_") + ".slice"
}

func siteSliceCgroupDir(siteID string) string {
	return path.Join("/sys/fs/cgroup/llstack.slice/llstack-site.slice", siteSliceName(siteID))
}

// opFunc, argümanları doğrular ve bir plan üretir; asla yürütmez.
type opFunc func(cfg *runtimeCfg, args json.RawMessage) (*plan, any, error)

// newRegistry, allowlist'teki op kümesini döndürür (ARCHITECTURE §3.2).
// Bu liste dışında hiçbir op YOKTUR.
func newRegistry(cfg *runtimeCfg) map[string]opFunc {
	return map[string]opFunc{
		"priv.ping":                opPing,
		"user.create":              opUserCreate,
		"user.delete":              opUserDelete,
		"user.exists":              opUserExists,
		"cgroup.bootstrap":         opCgroupBootstrap,
		"server.services":          opServerServices,
		"server.action":            opServerAction,
		"cgroup.limits":            opCgroupLimits,
		"quota.set":                opQuotaSet,
		"ols.test":                 opOlsTest,
		"ols.read_bundle":          opOlsReadBundle,
		"ols.install_bundle":       opOlsInstallBundle,
		"ols.remove_bundle":        opOlsRemoveBundle,
		"ols.reload":               opOlsReload,
		"ols.bootstrap_include":    opOlsBootstrapInclude,
		"site.prepare":             opSitePrepare,
		"site.teardown":            opSiteTeardown,
		"slice.apply":              opSliceApply,
		"slice.remove":             opSliceRemove,
		"lsphp.apply":              opLsphpApply,
		"lsphp.remove":             opLsphpRemove,
		"cgroup.cleanup":           opCgroupCleanup,
		"cgroup.read":              opCgroupRead,
		"site.status":              opSiteStatus,
		"quota.get":                opQuotaGet,
		"quota.status":             opQuotaStatus,
		"php.detect":               opPHPDetect,
		"php.install_ini":          opPHPInstallIni,
		"php.read_ini":             opPHPReadIni,
		"ols.webadmin_credentials": opOlsWebadminCredentials,
		"cron.apply":               opCronApply,
		"cron.timer_apply":         opCronTimerApply,
		"cron.timer_remove":        opCronTimerRemove,
		"cron.timer_run":           opCronTimerRun,
		"node.apply":               opNodeApply,
		"node.remove":              opNodeRemove,
		"redis.apply":              opRedisApply,
		"redis.remove":             opRedisRemove,
		"redis.status":             opRedisStatus,
		"site.clone_files":         opSiteCloneFiles,
		"firewall.list":            opFirewallList,
		"firewall.rule_add":        opFirewallRuleAdd,
		"firewall.rule_delete":     opFirewallRuleDelete,
		"firewall.ssh_port":        opSSHPortChange,
		"firewall.panel_port":      opPanelPortChange,
		"optimizer.read":           opOptimizerRead,
		"optimizer.apply":          opOptimizerApply,
	}
}

var (
	reNodeAppName  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,31}$`)
	reNodeAppPath  = regexp.MustCompile(`^/[a-zA-Z0-9/_.-]{0,127}$`)
	reNodeVersion  = regexp.MustCompile(`^[0-9]{1,2}(\.[0-9]{1,3}){0,2}$`)
	reNodeStartup  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._/:=@+, -]{0,255}$`)
	reNodeEnvKey   = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
)

const (
	minNodeAppPort = 29000
	maxNodeAppPort = 29999
)

var forbiddenNodeEnvKeys = map[string]bool{
	"LD_PRELOAD":      true,
	"LD_LIBRARY_PATH": true,
	"NODE_OPTIONS":    true,
	"PATH":            true,
	"HOME":            true,
	"USER":            true,
	"SHELL":           true,
	"BASH_ENV":        true,
	"ENV":             true,
	"PORT":            true,
	"HOST":            true,
}

// opNodeApply constructs a hardened systemd unit strictly inside the privileged
// helper from validated structured parameters (never accepts raw unit text).
func opNodeApply(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		Site          string            `json:"site"`
		AppID         string            `json:"app_id"`
		AppName       string            `json:"app_name"`
		AppPath       string            `json:"app_path"`
		StartupScript string            `json:"startup_script"`
		Port          int               `json:"port"`
		NodeVersion   string            `json:"node_version"`
		EnvVars       map[string]string `json:"env_vars"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("node.apply: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return nil, nil, errors.New("node.apply: invalid site id")
	}
	if err := cfg.registry.VerifySiteBinding(a.Site, "www-"+a.Site, ""); err != nil {
		return nil, nil, fmt.Errorf("node.apply: %w", err)
	}
	if !reSiteID.MatchString(a.AppID) {
		return nil, nil, errors.New("node.apply: invalid app id")
	}
	if !reNodeAppName.MatchString(a.AppName) {
		return nil, nil, errors.New("node.apply: invalid app_name")
	}
	if strings.Contains(a.AppPath, "..") {
		return nil, nil, errors.New("node.apply: invalid app_path")
	}
	cleanPath := path.Clean("/" + a.AppPath)
	if !reNodeAppPath.MatchString(cleanPath) {
		return nil, nil, errors.New("node.apply: invalid app_path")
	}
	if !reNodeVersion.MatchString(a.NodeVersion) {
		return nil, nil, errors.New("node.apply: invalid node_version")
	}
	if a.Port < minNodeAppPort || a.Port > maxNodeAppPort {
		return nil, nil, fmt.Errorf("node.apply: port must be in dedicated range %d..%d", minNodeAppPort, maxNodeAppPort)
	}
	startup := strings.TrimSpace(a.StartupScript)
	if !reNodeStartup.MatchString(startup) {
		return nil, nil, errors.New("node.apply: invalid startup_script")
	}
	if len(a.EnvVars) > 64 {
		return nil, nil, errors.New("node.apply: too many env_vars (max 64)")
	}

	envKeys := make([]string, 0, len(a.EnvVars))
	for k, v := range a.EnvVars {
		if !reNodeEnvKey.MatchString(k) {
			return nil, nil, fmt.Errorf("node.apply: invalid env key %q", k)
		}
		if forbiddenNodeEnvKeys[k] {
			return nil, nil, fmt.Errorf("node.apply: forbidden env key %q", k)
		}
		if len(v) > 1024 || strings.ContainsAny(v, "\r\n\x00%") {
			return nil, nil, fmt.Errorf("node.apply: invalid env value for %q", k)
		}
		envKeys = append(envKeys, k)
	}
	sort.Strings(envKeys)

	homeDir := path.Join(cfg.sitesRoot, a.Site, "home")
	workDir := homeDir
	if cleanPath != "/" {
		workDir = path.Join(homeDir, strings.TrimPrefix(cleanPath, "/"))
	}
	if _, err := cleanUnder(homeDir, workDir); err != nil {
		return nil, nil, fmt.Errorf("node.apply: working directory escape: %w", err)
	}

	siteUser := "www-" + a.Site
	siteTmp := path.Join(cfg.sitesRoot, a.Site, "tmp")
	siteSlice := siteSliceName(a.Site)
	var sb strings.Builder
	fmt.Fprintf(&sb, "[Unit]\nDescription=LLStack Node App %s (Site: %s)\nAfter=network.target %s\n\n", a.AppName, a.Site, siteSlice)
	sb.WriteString("[Service]\n")
	sb.WriteString("Type=simple\n")
	fmt.Fprintf(&sb, "User=%s\n", siteUser)
	fmt.Fprintf(&sb, "Group=%s\n", siteUser)
	fmt.Fprintf(&sb, "Slice=%s\n", siteSlice)
	fmt.Fprintf(&sb, "WorkingDirectory=%s\n", workDir)
	fmt.Fprintf(&sb, "ExecStart=/usr/bin/bash -c %s\n", strconv.Quote(fmt.Sprintf("if [ -s \"$HOME/.nvm/nvm.sh\" ]; then source \"$HOME/.nvm/nvm.sh\" && nvm use %s; fi; exec %s", a.NodeVersion, startup)))
	for _, k := range envKeys {
		fmt.Fprintf(&sb, "Environment=%s\n", strconv.Quote(k+"="+a.EnvVars[k]))
	}
	fmt.Fprintf(&sb, "Environment=PORT=%d\n", a.Port)
	sb.WriteString("Environment=HOST=127.0.0.1\n")
	sb.WriteString("Restart=on-failure\n")
	sb.WriteString("RestartSec=2s\n")
	sb.WriteString("UMask=0027\n")
	sb.WriteString("NoNewPrivileges=yes\n")
	sb.WriteString("PrivateTmp=yes\n")
	sb.WriteString("PrivateDevices=yes\n")
	sb.WriteString("ProtectSystem=strict\n")
	sb.WriteString("ProtectKernelTunables=yes\n")
	sb.WriteString("ProtectKernelModules=yes\n")
	sb.WriteString("ProtectControlGroups=yes\n")
	sb.WriteString("RestrictSUIDSGID=yes\n")
	sb.WriteString("LockPersonality=yes\n")
	sb.WriteString("CapabilityBoundingSet=\n")
	sb.WriteString("RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\n")
	sb.WriteString("IPAddressDeny=any\n")
	sb.WriteString("IPAddressAllow=127.0.0.1/32\n")
	sb.WriteString("IPAddressAllow=::1/128\n")
	fmt.Fprintf(&sb, "ReadWritePaths=%s %s\n\n", homeDir, siteTmp)
	sb.WriteString("[Install]\nWantedBy=multi-user.target\n")

	serviceName := fmt.Sprintf("llstack-node-%s-%s.service", a.Site, a.AppID)
	servicePath := path.Join(cfg.getSystemdDir(), serviceName)

	systemctl, _ := bin("systemctl")
	p := &plan{}
	p.write(fileWrite{path: servicePath, content: sb.String(), mode: 0o644})
	p.exec(systemctl, "daemon-reload")
	p.exec(systemctl, "enable", serviceName)
	p.exec(systemctl, "restart", serviceName)
	return p, map[string]any{"service": serviceName, "slice": siteSlice}, nil
}

// opNodeRemove stops and removes a systemd service for a Node.js app
func opNodeRemove(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		Site  string `json:"site"`
		AppID string `json:"app_id"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("node.remove: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return nil, nil, errors.New("node.remove: invalid site id")
	}
	if err := cfg.registry.VerifySiteBinding(a.Site, "www-"+a.Site, ""); err != nil {
		return nil, nil, fmt.Errorf("node.remove: %w", err)
	}
	if !reSiteID.MatchString(a.AppID) {
		return nil, nil, errors.New("node.remove: invalid app id")
	}

	serviceName := fmt.Sprintf("llstack-node-%s-%s.service", a.Site, a.AppID)
	servicePath := path.Join(cfg.getSystemdDir(), serviceName)

	systemctl, _ := bin("systemctl")
	p := &plan{}
	p.execBestEffort(systemctl, "stop", serviceName)
	p.execBestEffort(systemctl, "disable", serviceName)
	p.remove(servicePath)
	p.exec(systemctl, "daemon-reload")
	return p, map[string]any{"service": serviceName}, nil
}

// opCronApply, site kullanıcısının crontab dosyasını güvenli biçimde yazar.
// İçerik panel tarafından hazırlanır (job'lar DB'den okunur); priv yalnızca
// doğrulama + yazma işlemi yapar.
func opCronApply(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		Site    string `json:"site"`
		Content string `json:"content"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("cron.apply: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return nil, nil, errors.New("cron.apply: site kimliği geçersiz")
	}
	if len(a.Content) > 64<<10 {
		return nil, nil, errors.New("cron.apply: içerik 64 KiB sınırını aşıyor")
	}
	if err := cfg.registry.VerifySiteBinding(a.Site, "www-"+a.Site, ""); err != nil {
		return nil, nil, fmt.Errorf("cron.apply: %w", err)
	}
	siteUser := "www-" + a.Site
	// EL9/EL10 cronie stores per-user crontabs under /var/spool/cron/<user>.
	crontabPath := "/var/spool/cron/" + siteUser
	chown, _ := bin("chown")
	p := &plan{}
	p.mkdirMode("/var/spool/cron", 0o700)
	p.write(fileWrite{path: crontabPath, content: a.Content, mode: 0o600})
	p.exec(chown, siteUser+":"+siteUser, crontabPath)
	return p, map[string]any{"site": a.Site, "user": siteUser}, nil
}

// opOlsWebadminCredentials, OLS WebAdmin kimlik bilgilerini senkronlar
// (ARCHITECTURE §9.10: panel admin şifresiyle tek giriş çifti).
// apr1-MD5 hash'i SÜREÇ İÇİNDE hesaplanır ve htpasswd dosyasına yazılır —
// dış htpasswd binary'si YOKTUR (OLS yalnızca htpasswd.php taşır), parola
// hiçbir komut satırında görünmez.
func opOlsWebadminCredentials(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("ols.webadmin_credentials: %w", err)
	}
	if !reUserName.MatchString(a.Username) {
		return nil, nil, errors.New("ols.webadmin_credentials: kullanıcı adı geçersiz")
	}
	if len(a.Password) < 12 || len(a.Password) > 128 {
		return nil, nil, errors.New("ols.webadmin_credentials: parola 12..128 karakter olmalı")
	}
	salt, err := apr1Salt()
	if err != nil {
		return nil, nil, fmt.Errorf("ols.webadmin_credentials: %w", err)
	}
	line := a.Username + ":" + apr1Crypt(a.Password, salt) + "\n"
	p := &plan{}
	p.write(fileWrite{path: "/usr/local/lsws/admin/conf/htpasswd", content: line, mode: 0o600})
	return p, map[string]any{"username": a.Username}, nil
}

func opPing(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct{}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("priv.ping: %w", err)
	}
	return &plan{}, map[string]any{"version": Version, "goos": runtime.GOOS}, nil
}

func opUserCreate(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		Name  string `json:"name"`
		Home  string `json:"home"`
		Shell string `json:"shell"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("user.create: %w", err)
	}
	if !reUserName.MatchString(a.Name) {
		return nil, nil, errors.New("user.create: name geçersiz (^[a-z][a-z0-9_-]{0,31}$)")
	}
	// Değişmez: kullanıcı adı "www-<siteID>" biçimindedir ve home dizini
	// TAM olarak kendi site dizininde olmalıdır — panel hatasıyla bile
	// kullanıcı başka bir sitenin alanına yazılamaz.
	siteID := strings.TrimPrefix(a.Name, "www-")
	if siteID == a.Name || !reSiteID.MatchString(siteID) {
		return nil, nil, errors.New("user.create: name 'www-<siteID>' biçiminde olmalı")
	}
	home, err := cleanUnder(cfg.sitesRoot, a.Home)
	if err != nil {
		return nil, nil, fmt.Errorf("user.create: home: %w", err)
	}
	wantDir := path.Join(cfg.sitesRoot, siteID)
	if path.Dir(home) != wantDir {
		return nil, nil, fmt.Errorf("user.create: home %s altında olmalı", wantDir)
	}
	if path.Base(home) != "home" {
		return nil, nil, errors.New("user.create: home, site kökündeki 'home' dizini olmalı")
	}
	if a.Shell == "" {
		a.Shell = "/usr/sbin/nologin"
	}
	if _, ok := allowedShells[a.Shell]; !ok {
		return nil, nil, fmt.Errorf("user.create: shell izinli değil: %q", a.Shell)
	}

	useradd, _ := bin("useradd")
	chown, _ := bin("chown")
	p := &plan{}
	p.mkdirMode(home, 0o750)
	p.exec(useradd, "-U", "-d", home, "-s", a.Shell, a.Name)
	p.exec(chown, "-R", a.Name+":"+a.Name, home)

	return p, map[string]any{"name": a.Name, "home": home}, nil
}

func opUserDelete(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		Name string `json:"name"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("user.delete: %w", err)
	}
	if !strings.HasPrefix(a.Name, "www-") {
		return nil, nil, errors.New("user.delete: only 'www-<site>' accounts may be deleted")
	}
	siteID := strings.TrimPrefix(a.Name, "www-")
	if !reSiteID.MatchString(siteID) || a.Name == cfg.panelUser {
		return nil, nil, errors.New("user.delete: invalid site user")
	}
	if err := cfg.registry.VerifySiteBinding(siteID, a.Name, ""); err != nil {
		return nil, nil, fmt.Errorf("user.delete: %w", err)
	}
	userdel, _ := bin("userdel")
	p := &plan{}
	p.exec(userdel, a.Name)
	return p, map[string]any{"name": a.Name}, nil
}

// opUserExists süreç içi os/user.Lookup kullanır — exec yok.
func opUserExists(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		Name string `json:"name"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("user.exists: %w", err)
	}
	if !reUserName.MatchString(a.Name) {
		return nil, nil, errors.New("user.exists: name geçersiz")
	}
	_, err := user.Lookup(a.Name)
	exists := err == nil
	if err != nil {
		var unknown user.UnknownUserError
		switch {
		case errors.As(err, &unknown):
			exists = false // Linux: kullanıcı gerçekten yok
		case runtime.GOOS != "linux":
			exists = false // Windows geliştirme ortamı: hata tipi farklıdır
		default:
			return nil, nil, fmt.Errorf("user.exists: %w", err)
		}
	}
	return &plan{}, map[string]any{"exists": exists}, nil
}

func opCgroupBootstrap(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct{}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("cgroup.bootstrap: %w", err)
	}
	base, err := cleanUnder("/sys/fs/cgroup", cfg.cgroupBase)
	if err != nil {
		return nil, nil, fmt.Errorf("cgroup.bootstrap: %w", err)
	}
	sites := path.Join(base, "sites")
	chown, _ := bin("chown")
	p := &plan{}
	p.mkdir(base)
	// Enable controllers in root before creating child (sites)
	p.write(fileWrite{path: path.Join(base, "cgroup.subtree_control"), content: "+cpu +memory +pids\n", mode: 0o644})

	p.mkdir(sites)
	// Enable controllers in sites so that site001, site002 etc. get them
	p.write(fileWrite{path: path.Join(sites, "cgroup.subtree_control"), content: "+cpu +memory +pids\n", mode: 0o644})

	// Delegation: alt ağacın sahipliğini panel kullanıcısına devret
	// (panel, site cgroup'larını root olmadan yönetebilsin — §3).
	p.exec(chown, "-R", cfg.panelUser+":"+cfg.panelUser, base)
	return p, map[string]any{"base": base}, nil
}

func opCgroupLimits(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		Site       string `json:"site"`
		CPU        string `json:"cpu_max"`
		MemoryMax  uint64 `json:"memory_max"`
		MemoryHigh uint64 `json:"memory_high"`
		PIDsMax    uint64 `json:"pids_max"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("cgroup.limits: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return nil, nil, errors.New("cgroup.limits: site kimliği geçersiz")
	}
	if a.CPU != "" && a.CPU != "max" && !reCPUValue.MatchString(a.CPU) {
		return nil, nil, errors.New("cgroup.limits: cpu_max 'max' veya sayı olmalı")
	}
	if a.MemoryMax != 0 && (a.MemoryMax < minMemoryBytes || a.MemoryMax > maxMemoryBytes) {
		return nil, nil, fmt.Errorf("cgroup.limits: memory_max aralık dışı (%d..%d)", minMemoryBytes, maxMemoryBytes)
	}
	if a.MemoryHigh != 0 && (a.MemoryHigh < minMemoryBytes || a.MemoryHigh > maxMemoryBytes) {
		return nil, nil, fmt.Errorf("cgroup.limits: memory_high aralık dışı")
	}
	if a.MemoryMax != 0 && a.MemoryHigh != 0 && a.MemoryHigh > a.MemoryMax {
		return nil, nil, errors.New("cgroup.limits: memory_high, memory_max'tan büyük olamaz")
	}
	if a.PIDsMax != 0 && (a.PIDsMax < minPIDs || a.PIDsMax > maxPIDs) {
		return nil, nil, fmt.Errorf("cgroup.limits: pids_max aralık dışı (%d..%d)", minPIDs, maxPIDs)
	}

	dir := path.Join(cfg.cgroupBase, "sites", a.Site)
	p := &plan{}
	p.mkdir(dir)
	applied := map[string]any{}
	if a.CPU != "" {
		v := a.CPU
		if v != "max" {
			v += " 100000" // cgroup v2 cpu.max: "quota period"
		}
		p.write(fileWrite{path: path.Join(dir, "cpu.max"), content: v, mode: 0o644})
		applied["cpu_max"] = a.CPU
	}
	if a.MemoryMax != 0 {
		p.write(fileWrite{path: path.Join(dir, "memory.max"), content: strconv.FormatUint(a.MemoryMax, 10), mode: 0o644})
		applied["memory_max"] = a.MemoryMax
	}
	if a.MemoryHigh != 0 {
		p.write(fileWrite{path: path.Join(dir, "memory.high"), content: strconv.FormatUint(a.MemoryHigh, 10), mode: 0o644})
		applied["memory_high"] = a.MemoryHigh
	}
	if a.PIDsMax != 0 {
		p.write(fileWrite{path: path.Join(dir, "pids.max"), content: strconv.FormatUint(a.PIDsMax, 10), mode: 0o644})
		applied["pids_max"] = a.PIDsMax
	}
	return p, map[string]any{"site": a.Site, "applied": applied}, nil
}

func opQuotaSet(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		User   string `json:"user"`
		DiskMB uint64 `json:"disk_mb"`
		Inodes uint64 `json:"inodes"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("quota.set: %w", err)
	}
	if !strings.HasPrefix(a.User, "www-") {
		return nil, nil, errors.New("quota.set: only 'www-<site>' accounts may be modified")
	}
	siteID := strings.TrimPrefix(a.User, "www-")
	if !reSiteID.MatchString(siteID) || a.User == cfg.panelUser {
		return nil, nil, errors.New("quota.set: invalid site user")
	}
	if err := cfg.registry.VerifySiteBinding(siteID, a.User, ""); err != nil {
		return nil, nil, fmt.Errorf("quota.set: %w", err)
	}
	if a.DiskMB == 0 && a.Inodes == 0 {
		return nil, nil, errors.New("quota.set: disk_mb veya inodes verilmeli")
	}
	if a.DiskMB != 0 && (a.DiskMB < minDiskMB || a.DiskMB > maxDiskMB) {
		return nil, nil, fmt.Errorf("quota.set: disk_mb aralık dışı (%d..%d)", minDiskMB, maxDiskMB)
	}
	if a.Inodes != 0 && (a.Inodes < minInodes || a.Inodes > maxInodes) {
		return nil, nil, fmt.Errorf("quota.set: inodes aralık dışı (%d..%d)", minInodes, maxInodes)
	}

	// Select XFS (xfs_quota) or ext4 (setquota) according to mountinfo or test override.
	fsInfo := resolveQuotaFS(cfg)
	if !fsInfo.Available {
		return nil, nil, fmt.Errorf("quota.set: %s (%s)", fsInfo.Reason, fsInfo.Guidance)
	}
	p := &plan{}
	if fsInfo.Backend == "xfs_quota" {
		xfsBin, _ := bin("xfs_quota")
		cmd := fmt.Sprintf("limit -u bsoft=%dm bhard=%dm isoft=%d ihard=%d %s",
			a.DiskMB, a.DiskMB, a.Inodes, a.Inodes, a.User)
		p.execRequireEmptyOutput(xfsBin, "-x", "-c", cmd, fsInfo.MountPoint)
		return p, map[string]any{
			"user": a.User, "disk_mb": a.DiskMB, "inodes": a.Inodes,
			"filesystem": fsInfo.MountPoint, "fs_type": fsInfo.FSType, "backend": "xfs_quota",
		}, nil
	}
	// ext4 setquota: 1 KiB blocks -> MiB * 1024.
	blocks := a.DiskMB * 1024
	setquota, _ := bin("setquota")
	p.exec(setquota,
		"-u", a.User,
		strconv.FormatUint(blocks, 10), strconv.FormatUint(blocks, 10),
		strconv.FormatUint(a.Inodes, 10), strconv.FormatUint(a.Inodes, 10),
		fsInfo.MountPoint)
	return p, map[string]any{
		"user": a.User, "disk_mb": a.DiskMB, "inodes": a.Inodes,
		"filesystem": fsInfo.MountPoint, "fs_type": fsInfo.FSType, "backend": "setquota",
	}, nil
}

func resolveQuotaFS(cfg *runtimeCfg) QuotaFSInfo {
	target := "/"
	if cfg != nil && cfg.quotaFS != "" {
		target = cfg.quotaFS
	}
	if cfg != nil && cfg.quotaFSType != "" {
		switch cfg.quotaFSType {
		case "xfs":
			return QuotaFSInfo{TargetPath: target, MountPoint: target, FSType: "xfs", Backend: "xfs_quota", QuotaMode: "uquota", Available: true}
		case "ext4":
			return QuotaFSInfo{TargetPath: target, MountPoint: target, FSType: "ext4", Backend: "setquota", QuotaMode: "usrquota", Available: true}
		}
	}
	return detectQuotaFS(target)
}

func opQuotaStatus(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct{}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("quota.status: %w", err)
	}
	info := resolveQuotaFS(cfg)
	return &plan{}, map[string]any{
		"target_path": info.TargetPath,
		"mount_point": info.MountPoint,
		"fs_type":     info.FSType,
		"backend":     info.Backend,
		"quota_mode":  info.QuotaMode,
		"available":   info.Available,
		"reason":      info.Reason,
		"guidance":    info.Guidance,
	}, nil
}

// Deprecated free-form host config ops (firewall.apply, sshd.install_config,
// logrotate.install_config) were removed in v2.0 hardening:
//   - SFTP uses the standalone pure-Go SFTP server (never writes sshd_config.d)
//   - Host firewall rules use structured firewall.rule_add/delete/ssh_port/panel_port
//     and litehttpd-firewalld ops

// --- OLS operasyonları (ARCHITECTURE §3.2, W3) ---

// olsVhostsDir, OLS native vhost kökü (OLS 1.7+).
const olsVhostsDir = "/usr/local/lsws/conf/vhosts"

// olsFileAllowlist: bir site bundle'ında bulunabilecek dosya adları.
var olsFileAllowlist = map[string]struct{}{
	"main.conf":   {},
	"vhconf.conf": {},
}

const (
	olsBundleFileLimit    = 8
	olsBundleContentLimit = 256 << 10 // 256 KiB
)

func opOlsTest(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct{}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("ols.test: %w", err)
	}
	lshttpd, _ := bin("lshttpd")
	p := &plan{}
	p.exec(lshttpd, "-t")
	p.actions[len(p.actions)-1].exec.tolerateWarn = true
	return p, map[string]any{"tested": true}, nil
}

// opOlsReadBundle: snapshot için mevcut bundle dosyalarını okur (süreç içi).
func opOlsReadBundle(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		Site string `json:"site"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("ols.read_bundle: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return nil, nil, errors.New("ols.read_bundle: site kimliği geçersiz")
	}
	dir := path.Join(olsVhostsDir, a.Site)
	files := []map[string]any{}
	for name := range olsFileAllowlist {
		full := path.Join(dir, name)
		b, err := os.ReadFile(full)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, nil, fmt.Errorf("ols.read_bundle: %w", err)
		}
		if len(b) > olsBundleContentLimit {
			return nil, nil, fmt.Errorf("ols.read_bundle: %s beklenmeyen boyutta (%d)", name, len(b))
		}
		st, err := os.Stat(full)
		if err != nil {
			return nil, nil, fmt.Errorf("ols.read_bundle: %w", err)
		}
		files = append(files, map[string]any{
			"name":    name,
			"content": string(b),
			"mode":    int(st.Mode().Perm()),
		})
	}
	return &plan{}, map[string]any{"site": a.Site, "files": files}, nil
}

type bundleFile struct {
	Name    string `json:"name"`
	Content string `json:"content"`
	Mode    int    `json:"mode"`
}

func validateBundle(a struct {
	Site  string       `json:"site"`
	Files []bundleFile `json:"files"`
}, opName string) (string, []bundleFile, error) {
	if !reSiteID.MatchString(a.Site) {
		return "", nil, errors.New(opName + ": site kimliği geçersiz")
	}
	if len(a.Files) == 0 || len(a.Files) > olsBundleFileLimit {
		return "", nil, fmt.Errorf("%s: dosya sayısı 1..%d olmalı", opName, olsBundleFileLimit)
	}
	seen := map[string]bool{}
	for _, f := range a.Files {
		if _, ok := olsFileAllowlist[f.Name]; !ok {
			return "", nil, fmt.Errorf("%s: dosya izinli değil: %q", opName, f.Name)
		}
		if seen[f.Name] {
			return "", nil, fmt.Errorf("%s: tekrarlanan dosya: %q", opName, f.Name)
		}
		seen[f.Name] = true
		if len(f.Content) > olsBundleContentLimit {
			return "", nil, fmt.Errorf("%s: %s içerik sınırını aşıyor", opName, f.Name)
		}
		if strings.ContainsRune(f.Content, '\x00') {
			return "", nil, fmt.Errorf("%s: %s NUL bayt içeriyor", opName, f.Name)
		}
		if f.Mode != 0 && (f.Mode < 0o600 || f.Mode > 0o644) {
			return "", nil, fmt.Errorf("%s: %s mode 0600..0644 olmalı", opName, f.Name)
		}
	}
	dir := path.Join(olsVhostsDir, a.Site)
	return dir, a.Files, nil
}

func opOlsInstallBundle(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		Site  string       `json:"site"`
		Files []bundleFile `json:"files"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("ols.install_bundle: %w", err)
	}
	dir, files, err := validateBundle(a, "ols.install_bundle")
	if err != nil {
		return nil, nil, err
	}
	p := &plan{}
	p.mkdir(dir)
	if st, err := os.Stat(path.Join(cfg.sitesRoot, a.Site)); err == nil && st.IsDir() {
		cacheDir := path.Join(cfg.sitesRoot, a.Site, "lscache")
		workerUser, workerGroup := detectOLSWorker(cfg.getOLSConfPath())
		chown, _ := bin("chown")
		if fi, cerr := os.Lstat(cacheDir); os.IsNotExist(cerr) {
			chmod, _ := bin("chmod")
			p.mkdirMode(cacheDir, 0o750)
			p.exec(chown, "-h", workerUser+":"+workerGroup, cacheDir)
			p.exec(chmod, "0750", cacheDir)
		} else if cerr == nil && fi.Mode()&os.ModeSymlink == 0 && fi.IsDir() {
			// Idempotently align existing lscache ownership after OLS 1.9.6 lswrkr upgrade;
			// intentionally skip chmod so SGID bits are not altered under RestrictSUIDSGID.
			p.exec(chown, "-h", workerUser+":"+workerGroup, cacheDir)
		}
	}
	installed := []string{}
	for _, f := range files {
		mode := os.FileMode(f.Mode)
		if mode == 0 {
			mode = 0o644
		}
		p.write(fileWrite{path: path.Join(dir, f.Name), content: f.Content, mode: mode})
		installed = append(installed, f.Name)
	}
	return p, map[string]any{"site": a.Site, "installed": installed}, nil
}

func opOlsRemoveBundle(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		Site  string   `json:"site"`
		Names []string `json:"names"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("ols.remove_bundle: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return nil, nil, errors.New("ols.remove_bundle: site kimliği geçersiz")
	}
	if len(a.Names) == 0 || len(a.Names) > olsBundleFileLimit {
		return nil, nil, fmt.Errorf("ols.remove_bundle: ad sayısı 1..%d olmalı", olsBundleFileLimit)
	}
	seen := map[string]bool{}
	p := &plan{}
	removed := []string{}
	for _, n := range a.Names {
		if _, ok := olsFileAllowlist[n]; !ok {
			return nil, nil, fmt.Errorf("ols.remove_bundle: dosya izinli değil: %q", n)
		}
		if seen[n] {
			return nil, nil, fmt.Errorf("ols.remove_bundle: tekrarlanan dosya: %q", n)
		}
		seen[n] = true
		p.remove(path.Join(olsVhostsDir, a.Site, n))
		removed = append(removed, n)
	}
	// Tüm bundle dosyaları silinince vhost dizinini de kaldır.
	// OLS'nin "include conf/vhosts/*/main.conf" wildcard'ı bu dizini
	// görmemeli; aksi hâlde eksik vhconf.conf nedeniyle config testi bozulur.
	if len(seen) == len(olsFileAllowlist) {
		p.removeAll(path.Join(olsVhostsDir, a.Site))
	}
	return p, map[string]any{"site": a.Site, "removed": removed}, nil
}

func opOlsReload(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct{}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("ols.reload: %w", err)
	}
	lswsctrl, _ := bin("lswsctrl")
	p := &plan{}
	p.exec(lswsctrl, "reload")
	return p, map[string]any{"reloaded": true}, nil
}

// opOlsBootstrapInclude idempotently ensures LiteHTTPD httpd_config.conf loads
// the litehttpd_htaccess module and includes managed vhost main.conf files.
func opOlsBootstrapInclude(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct{}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("ols.bootstrap_include: %w", err)
	}
	confPath := cfg.getOLSConfPath()
	rawConf, err := os.ReadFile(confPath)
	if err != nil {
		return nil, nil, fmt.Errorf("ols.bootstrap_include: read %s: %w", confPath, err)
	}
	content := string(rawConf)
	changed := false

	const includeLine = "include /usr/local/lsws/conf/vhosts/*/main.conf"
	reInclude := regexp.MustCompile(`(?m)^\s*include\s+/usr/local/lsws/conf/vhosts/\*/main\.conf\s*$`)
	if !reInclude.MatchString(content) {
		if !strings.HasSuffix(content, "\n") {
			content += "\n"
		}
		content += "\n# Managed by LLStack Panel — load site virtual hosts\n" + includeLine + "\n"
		changed = true
	}
	if !regexp.MustCompile(`(?m)^\s*module\s+litehttpd_htaccess(?:\s*\{|\b)`).MatchString(content) {
		content += "\nmodule litehttpd_htaccess {\n  ls_enabled              1\n}\n"
		changed = true
	}

	p := &plan{}
	if changed {
		lshttpd, _ := bin("lshttpd")
		lswsctrl, _ := bin("lswsctrl")
		p.write(fileWrite{path: confPath + ".llstack-bak", content: string(rawConf), mode: 0o640})
		p.write(fileWrite{path: confPath, content: content, mode: 0o644})
		p.exec(lshttpd, "-t")
		p.actions[len(p.actions)-1].exec.tolerateWarn = true
		p.exec(lswsctrl, "reload")
	}
	return p, map[string]any{"changed": changed, "config": confPath}, nil
}

// opSliceApply provisions a per-site systemd slice (llstack-site-<site>.slice)
// under llstack.slice for kernel-enforced CPU, memory, and task accounting.
func opSliceApply(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		Site       string `json:"site"`
		CPU        string `json:"cpu_max"`
		MemoryMax  uint64 `json:"memory_max"`
		MemoryHigh uint64 `json:"memory_high"`
		PIDsMax    uint64 `json:"pids_max"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("slice.apply: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return nil, nil, errors.New("slice.apply: invalid site id")
	}
	if err := cfg.registry.VerifySiteBinding(a.Site, "www-"+a.Site, ""); err != nil {
		return nil, nil, fmt.Errorf("slice.apply: %w", err)
	}
	if a.CPU != "" && a.CPU != "max" && !reCPUValue.MatchString(a.CPU) {
		return nil, nil, errors.New("slice.apply: cpu_max must be 'max' or numeric microseconds")
	}
	if a.MemoryMax != 0 && (a.MemoryMax < minMemoryBytes || a.MemoryMax > maxMemoryBytes) {
		return nil, nil, fmt.Errorf("slice.apply: memory_max out of bounds (%d..%d)", minMemoryBytes, maxMemoryBytes)
	}
	if a.MemoryHigh != 0 && (a.MemoryHigh < minMemoryBytes || a.MemoryHigh > maxMemoryBytes) {
		return nil, nil, errors.New("slice.apply: memory_high out of bounds")
	}
	if a.MemoryMax != 0 && a.MemoryHigh != 0 && a.MemoryHigh > a.MemoryMax {
		return nil, nil, errors.New("slice.apply: memory_high cannot exceed memory_max")
	}
	if a.PIDsMax != 0 && (a.PIDsMax < minPIDs || a.PIDsMax > maxPIDs) {
		return nil, nil, fmt.Errorf("slice.apply: pids_max out of bounds (%d..%d)", minPIDs, maxPIDs)
	}

	sliceName := siteSliceName(a.Site)
	slicePath := path.Join(cfg.getSystemdDir(), sliceName)

	var sb strings.Builder
	fmt.Fprintf(&sb, "[Unit]\nDescription=LLStack Site Resource Slice (%s)\nBefore=slices.target\n\n", a.Site)
	sb.WriteString("[Slice]\n")
	sb.WriteString("CPUAccounting=yes\n")
	sb.WriteString("MemoryAccounting=yes\n")
	sb.WriteString("TasksAccounting=yes\n")
	if a.CPU != "" && a.CPU != "max" {
		if us, err := strconv.ParseUint(a.CPU, 10, 64); err == nil && us > 0 {
			pct := (us * 100) / 100000
			if pct < 1 {
				pct = 1
			}
			fmt.Fprintf(&sb, "CPUQuota=%d%%\n", pct)
		}
	}
	if a.MemoryMax > 0 {
		fmt.Fprintf(&sb, "MemoryMax=%d\n", a.MemoryMax)
	}
	if a.MemoryHigh > 0 {
		fmt.Fprintf(&sb, "MemoryHigh=%d\n", a.MemoryHigh)
	}
	if a.PIDsMax > 0 {
		fmt.Fprintf(&sb, "TasksMax=%d\n", a.PIDsMax)
	}

	systemctl, _ := bin("systemctl")
	p := &plan{}
	p.write(fileWrite{path: slicePath, content: sb.String(), mode: 0o644})
	p.exec(systemctl, "daemon-reload")
	p.exec(systemctl, "start", sliceName)
	return p, map[string]any{"site": a.Site, "slice": sliceName}, nil
}

// opSliceRemove stops and removes the per-site systemd slice unit.
func opSliceRemove(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		Site string `json:"site"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("slice.remove: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return nil, nil, errors.New("slice.remove: invalid site id")
	}
	sliceName := siteSliceName(a.Site)
	slicePath := path.Join(cfg.getSystemdDir(), sliceName)

	systemctl, _ := bin("systemctl")
	p := &plan{}
	p.execBestEffort(systemctl, "stop", sliceName)
	p.remove(slicePath)
	p.exec(systemctl, "daemon-reload")
	return p, map[string]any{"site": a.Site, "slice": sliceName}, nil
}

// opLsphpApply provisions a per-site systemd-managed LSAPI service bound to
// llstack-site-<site>.slice and User=www-<site>, listening on an isolated Unix
// socket at /run/llstack/lsphp/<site>/lsphp.sock (0660 www-<site>:<workerGroup>).
func opLsphpApply(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		Site       string `json:"site"`
		PHPVersion string `json:"php_version"`
		Children   int    `json:"children"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("lsphp.apply: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return nil, nil, errors.New("lsphp.apply: invalid site id")
	}
	if !rePHPVer.MatchString(a.PHPVersion) {
		return nil, nil, fmt.Errorf("lsphp.apply: unsupported php_version %q", a.PHPVersion)
	}
	if a.Children == 0 {
		a.Children = 20
	}
	if a.Children < 1 || a.Children > 200 {
		return nil, nil, errors.New("lsphp.apply: children must be 1..200")
	}

	siteUser := "www-" + a.Site
	if err := cfg.registry.VerifySiteBinding(a.Site, siteUser, ""); err != nil {
		return nil, nil, fmt.Errorf("lsphp.apply: %w", err)
	}

	_, workerGroup := detectOLSWorker(cfg.getOLSConfPath())
	lsphpBin := resolveLSPHPBinary(a.PHPVersion)
	sockDir := path.Join(cfg.getLsphpRunDir(), a.Site)
	sockPath := path.Join(sockDir, "lsphp.sock")
	iniPath := iniPathFor(cfg, a.Site)
	tmpDir := path.Join(cfg.sitesRoot, a.Site, "tmp")

	sliceName := siteSliceName(a.Site)
	serviceName := fmt.Sprintf("llstack-lsphp@%s.service", a.Site)
	dropInDir := path.Join(cfg.getSystemdDir(), serviceName+".d")
	dropInPath := path.Join(dropInDir, "10-llstack.conf")

	var sb strings.Builder
	fmt.Fprintf(&sb, "[Unit]\nDescription=LLStack PHP %s LSAPI Worker (%s)\n", a.PHPVersion, a.Site)
	fmt.Fprintf(&sb, "After=network.target %s\nPartOf=%s\n\n", sliceName, sliceName)
	sb.WriteString("[Service]\n")
	fmt.Fprintf(&sb, "User=%s\nGroup=%s\nSlice=%s\n", siteUser, siteUser, sliceName)
	fmt.Fprintf(&sb, "RuntimeDirectory=llstack/lsphp/%s\nRuntimeDirectoryMode=0750\nRuntimeDirectoryPreserve=no\n", a.Site)
	sb.WriteString("UMask=0077\nNoNewPrivileges=yes\nPrivateTmp=yes\nPrivateDevices=yes\n")
	sb.WriteString("ProtectSystem=strict\nProtectHome=yes\nRestrictSUIDSGID=yes\n")
	fmt.Fprintf(&sb, "ReadWritePaths=%s %s\n", path.Join(cfg.sitesRoot, a.Site, "home"), tmpDir)
	fmt.Fprintf(&sb, "Environment=PHP_LSAPI_CHILDREN=%d\n", a.Children)
	sb.WriteString("Environment=PHP_LSAPI_MAX_REQUESTS=5000\n")
	fmt.Fprintf(&sb, "Environment=TMPDIR=%s\n", tmpDir)
	sb.WriteString("ExecStart=\n")
	fmt.Fprintf(&sb, "ExecStart=%s -b %s -c %s\n", lsphpBin, sockPath, iniPath)
	fmt.Fprintf(&sb, "ExecStartPost=+%s lsphp-sock-ready --site %s --group %s\n", cfg.getLLStackPrivBin(), a.Site, workerGroup)

	chown, _ := bin("chown")
	systemctl, _ := bin("systemctl")
	p := &plan{}
	p.mkdirMode(cfg.getLsphpRunDir(), 0o755)
	p.mkdirMode(sockDir, 0o750)
	p.exec(chown, "-h", siteUser+":"+workerGroup, sockDir)
	p.mkdirMode(path.Dir(iniPath), 0o750)
	if _, err := os.Lstat(iniPath); errors.Is(err, os.ErrNotExist) {
		p.write(fileWrite{path: iniPath, content: "; Managed by LLStack Panel\nexpose_php = Off\n", mode: 0o640})
	}
	// Keep conf/ and php.ini root-owned (0750/0640 root:www-<site>) so site user can read
	// php.ini during LSAPI startup but cannot replace it with a symlink.
	p.exec(chown, "-h", "root:"+siteUser, path.Dir(iniPath))
	p.exec(chown, "-h", "root:"+siteUser, iniPath)
	p.mkdirMode(dropInDir, 0o755)
	p.write(fileWrite{path: dropInPath, content: sb.String(), mode: 0o644})
	p.exec(systemctl, "daemon-reload")
	p.exec(systemctl, "enable", serviceName)
	p.exec(systemctl, "restart", serviceName)

	return p, map[string]any{
		"site":        a.Site,
		"php_version": a.PHPVersion,
		"service":     serviceName,
		"slice":       sliceName,
		"socket":      sockPath,
		"binary":      lsphpBin,
	}, nil
}

// opLsphpRemove stops, disables, and cleans up a site's systemd LSAPI worker.
func opLsphpRemove(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		Site string `json:"site"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("lsphp.remove: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return nil, nil, errors.New("lsphp.remove: invalid site id")
	}
	serviceName := fmt.Sprintf("llstack-lsphp@%s.service", a.Site)
	dropInDir := path.Join(cfg.getSystemdDir(), serviceName+".d")
	sockDir := path.Join(cfg.getLsphpRunDir(), a.Site)

	systemctl, _ := bin("systemctl")
	p := &plan{}
	p.execBestEffort(systemctl, "stop", serviceName)
	p.execBestEffort(systemctl, "disable", serviceName)
	p.removeAll(dropInDir)
	p.removeAll(sockDir)
	p.exec(systemctl, "daemon-reload")
	return p, map[string]any{"site": a.Site, "service": serviceName}, nil
}

// --- Site yaşam döngüsü operasyonları (W4) ---

// opSitePrepare creates the per-site directory tree with multi-tenant isolation:
// root & home & logs are owned by www-<site>:<olsWorkerGroup> (0750) so LiteHTTPD
// workers serve static files immediately without mutating /etc/group, while tmp
// and conf remain strictly private to www-<site>.
func opSitePrepare(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		Site string `json:"site"`
		User string `json:"user"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("site.prepare: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return nil, nil, errors.New("site.prepare: site kimliği geçersiz")
	}
	if a.User != "www-"+a.Site {
		return nil, nil, errors.New("site.prepare: user 'www-<site>' biçiminde olmalı")
	}
	root := path.Join(cfg.sitesRoot, a.Site)
	workerUser, workerGroup := detectOLSWorker(cfg.getOLSConfPath())
	chown, _ := bin("chown")
	chmod, _ := bin("chmod")
	p := &plan{}
	// Root owns <sitesRoot>/<site>, conf/, and logs/ so www-<site> can NEVER rename
	// home/, conf/, logs/, lscache/, or tmp/ into symlinks targeting host paths.
	p.mkdirMode(path.Join(root, "logs"), 0o750)
	p.mkdirMode(path.Join(root, "tmp"), 0o700)
	p.mkdirMode(path.Join(root, "conf"), 0o750)
	p.mkdirMode(path.Join(root, "home"), 0o750)
	p.mkdirMode(path.Join(root, "lscache"), 0o750)
	// Site root is 0711 root:root (traverse-only for tenants and worker; zero write/list)
	// while every child dir enforces other=0 (0750/0700), preventing cross-tenant access
	// AND preventing any tenant from renaming home/conf/logs/lscache/tmp into symlinks.
	p.exec(chown, "-h", "root:root", root)
	p.exec(chmod, "0711", root)
	p.exec(chown, "-h", "root:"+workerGroup, path.Join(root, "logs"))
	p.exec(chmod, "0750", path.Join(root, "logs"))
	p.exec(chown, "-h", "root:"+a.User, path.Join(root, "conf"))
	p.exec(chmod, "0750", path.Join(root, "conf"))
	p.exec(chown, "-h", a.User+":"+a.User, path.Join(root, "tmp"))
	p.exec(chmod, "0700", path.Join(root, "tmp"))
	p.exec(chown, "-h", a.User+":"+workerGroup, path.Join(root, "home"))
	p.exec(chmod, "0750", path.Join(root, "home"))
	// lscache is created with 0750 via mkdirMode above; avoid re-running chmod on subsequent
	// site.prepare / drift.repair calls because LiteHTTPD sets SGID (2770) on its cache dir
	// and llstack-priv enforces RestrictSUIDSGID=yes.
	p.exec(chown, "-h", workerUser+":"+workerGroup, path.Join(root, "lscache"))
	return p, map[string]any{"site": a.Site, "root": root, "worker_group": workerGroup}, nil
}

// appendSiteUnitsCleanup discovers and schedules safe teardown of all site-scoped
// systemd units (cron timers/services, per-user Valkey/Redis, Node.js apps),
// runtime redis socket dir, and any legacy /var/spool/cron/www-<site> crontab.
func appendSiteUnitsCleanup(cfg *runtimeCfg, p *plan, siteID string) {
	systemctl, _ := bin("systemctl")
	sysDir := cfg.getSystemdDir()
	cronPrefix := "llstack-cron-" + siteID + "-"
	nodePrefix := "llstack-node-" + siteID + "-"
	redisSvc := redisServiceName(siteID)
	sliceUnit := siteSliceName(siteID)

	foundUnits := false
	if entries, err := os.ReadDir(sysDir); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			if strings.HasPrefix(name, cronPrefix) && (strings.HasSuffix(name, ".timer") || strings.HasSuffix(name, ".service")) ||
				strings.HasPrefix(name, nodePrefix) && strings.HasSuffix(name, ".service") ||
				name == redisSvc {
				foundUnits = true
				p.execBestEffort(systemctl, "disable", "--now", "--no-block", name)
				p.execBestEffort(systemctl, "stop", "--no-block", name)
				p.remove(path.Join(sysDir, name))
			}
		}
	}
	// Always stop & remove slice unit and per-site redis socket dir / legacy crontab idempotently.
	p.execBestEffort(systemctl, "stop", "--no-block", sliceUnit)
	p.remove(path.Join(sysDir, sliceUnit))
	p.removeAll(path.Join(cfg.getRedisRunDir(), siteID))
	p.remove("/var/spool/cron/www-" + siteID)
	if foundUnits {
		p.execBestEffort(systemctl, "daemon-reload")
	}
}

// opSiteTeardown removes the site root tree and any leftover site-scoped systemd units/runtime dirs.
func opSiteTeardown(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		Site string `json:"site"`
		User string `json:"user"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("site.teardown: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return nil, nil, errors.New("site.teardown: site kimliği geçersiz")
	}
	if a.User != "www-"+a.Site {
		return nil, nil, errors.New("site.teardown: user 'www-<site>' biçiminde olmalı")
	}
	root := path.Join(cfg.sitesRoot, a.Site)
	p := &plan{}
	appendSiteUnitsCleanup(cfg, p, a.Site)
	p.removeAll(root)
	return p, map[string]any{"site": a.Site, "root": root}, nil
}

// opSiteCloneFiles securely copies files from one site to another (for staging).
func opSiteCloneFiles(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		SrcSite string `json:"src_site"`
		DstSite string `json:"dst_site"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("site.clone_files: %w", err)
	}
	if !reSiteID.MatchString(a.SrcSite) || !reSiteID.MatchString(a.DstSite) {
		return nil, nil, errors.New("site.clone_files: site kimliği geçersiz")
	}
	if err := cfg.registry.VerifySiteBinding(a.SrcSite, "www-"+a.SrcSite, ""); err != nil {
		return nil, nil, fmt.Errorf("site.clone_files src: %w", err)
	}
	if err := cfg.registry.VerifySiteBinding(a.DstSite, "www-"+a.DstSite, ""); err != nil {
		return nil, nil, fmt.Errorf("site.clone_files dst: %w", err)
	}

	srcHomeDir := path.Join(cfg.sitesRoot, a.SrcSite, "home")
	dstHomeDir := path.Join(cfg.sitesRoot, a.DstSite, "home")
	for _, d := range []string{srcHomeDir, dstHomeDir} {
		if fi, err := os.Lstat(d); err == nil {
			if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
				return nil, nil, fmt.Errorf("site.clone_files: refusing symlink or non-directory %s", d)
			}
		}
	}

	srcHome := srcHomeDir + "/"
	dstHome := dstHomeDir + "/"
	dstUser := "www-" + a.DstSite
	_, workerGroup := detectOLSWorker(cfg.getOLSConfPath())

	rsyncPath, _ := bin("rsync")
	chownPath, _ := bin("chown")

	p := &plan{}
	// --no-links prevents copying arbitrary symlinks across tenant sites;
	// chown -h -P -R never follows symlinks.
	p.exec(rsyncPath, "-a", "--delete", "--no-links", srcHome, dstHome)
	p.exec(chownPath, "-h", "-P", "-R", dstUser+":"+dstUser, dstHomeDir)
	p.exec(chownPath, "-h", dstUser+":"+workerGroup, dstHomeDir)

	return p, map[string]any{"src": srcHome, "dst": dstHome}, nil
}

// opCgroupCleanup, site cgroup alt dizinini kaldırır. Cgroup içinde
// yaşayan süreçler varsa çekirdek reddeder (EBUSY) — hata panelde
// "deleting" durumunda kalır ve admin yeniden dener.
func opCgroupCleanup(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		Site string `json:"site"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("cgroup.cleanup: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return nil, nil, errors.New("cgroup.cleanup: site kimliği geçersiz")
	}
	dir := path.Join(cfg.cgroupBase, "sites", a.Site)
	p := &plan{}
	// Stop & remove per-site systemd units (cron/redis/node/slice) BEFORE user.delete runs.
	appendSiteUnitsCleanup(cfg, p, a.Site)
	p.removeAll(dir)
	return p, map[string]any{"site": a.Site}, nil
}

// opCgroupRead, site cgroup limitlerinin GERÇEK değerlerini okur (drift).
// Eksik dosyalar sessizce atlanır — "limit yok" demektir.
func opCgroupRead(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		Site string `json:"site"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("cgroup.read: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return nil, nil, errors.New("cgroup.read: site kimliği geçersiz")
	}
	dir := siteSliceCgroupDir(a.Site)
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		dir = path.Join(cfg.cgroupBase, "sites", a.Site)
	}
	values := map[string]any{}
	for _, f := range []string{"cpu.max", "memory.max", "memory.high", "pids.max"} {
		b, err := os.ReadFile(path.Join(dir, f))
		if err != nil {
			continue // dosya yok → değer yok
		}
		values[f] = strings.TrimSpace(string(b))
	}
	return &plan{}, map[string]any{"site": a.Site, "values": values}, nil
}

// opSiteStatus, site dizinlerinin (home/logs/tmp) varlığını ve modunu okur (drift).
func opSiteStatus(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		Site string `json:"site"`
		User string `json:"user"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("site.status: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return nil, nil, errors.New("site.status: site kimliği geçersiz")
	}
	if a.User != "www-"+a.Site {
		return nil, nil, errors.New("site.status: user 'www-<site>' biçiminde olmalı")
	}
	root := path.Join(cfg.sitesRoot, a.Site)
	dirs := map[string]any{}
	for _, d := range []string{"home", "logs", "tmp"} {
		st, err := os.Stat(path.Join(root, d))
		if err != nil {
			dirs[d] = map[string]any{"exists": false}
			continue
		}
		dirs[d] = map[string]any{"exists": true, "mode": int(st.Mode().Perm())}
	}
	return &plan{}, map[string]any{"site": a.Site, "dirs": dirs}, nil
}

// opQuotaGet, kullanıcının quota hard limitlerini okur (drift).
// Quota etkin değilse hata değil "available:false" döner — bu bir drift
// değil kurulum (W13) sorunudur.
func opQuotaGet(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		User string `json:"user"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("quota.get: %w", err)
	}
	if !reUserName.MatchString(a.User) {
		return nil, nil, errors.New("quota.get: user geçersiz")
	}
	u, err := user.Lookup(a.User)
	if err != nil {
		if runtime.GOOS != "linux" {
			// Windows geliştirme ortamında kullanıcı veritabanı farklıdır;
			// user.exists ile aynı davranış: sorgulanamayan = yok.
			return &plan{}, map[string]any{"user": a.User, "available": false, "reason": "kullanıcı bulunamadı"}, nil
		}
		return nil, nil, fmt.Errorf("quota.get: kullanıcı bulunamadı: %w", err)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return nil, nil, fmt.Errorf("quota.get: uid: %w", err)
	}
	fsInfo := resolveQuotaFS(cfg)
	usage, err := readQuota(fsInfo, a.User, uint32(uid))
	if err != nil {
		return &plan{}, map[string]any{
			"user": a.User, "available": false,
			"fs_type": fsInfo.FSType, "mount_point": fsInfo.MountPoint, "backend": fsInfo.Backend,
			"reason": err.Error(), "guidance": fsInfo.Guidance,
		}, nil
	}
	return &plan{}, map[string]any{
		"user": a.User, "available": true,
		"fs_type": fsInfo.FSType, "mount_point": fsInfo.MountPoint, "backend": fsInfo.Backend,
		"disk_blocks": usage.HardBlocks, "disk_used_blocks": usage.UsedBlocks,
		"inodes": usage.HardInodes, "inodes_used": usage.UsedInodes,
	}, nil
}

// --- PHP operasyonları (W6) ---

var reLSPhpDir = regexp.MustCompile(`^lsphp[0-9]{2}$`)

const phpIniLimit = 64 << 10 // 64 KiB

// opPHPDetect scans REMI (/opt/remi/phpNN/root/usr/bin/lsphp) and legacy OLS
// (/usr/local/lsws/lsphpNN/bin/lsphp) installations without user input.
func opPHPDetect(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct{}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("php.detect: %w", err)
	}
	detected, paths := detectInstalledPHPVersions()
	versions := make(map[string]any, len(detected))
	for v, ok := range detected {
		versions[v] = ok
	}
	return &plan{}, map[string]any{"versions": versions, "paths": paths}, nil
}

// reIniLine, php.ini satırlarının izin verilen biçimi:
//
//	yönerge[boşluk]=[boşluk]değer
//
// Değer karakter kümesi DAR tutulur (harf/rakam/./ /:+_- ve boşluk):
// allowlist anahtarlarımızın (boyutlar, tam sayılar, On/Off, zaman dilimi)
// ihtiyaç duyduğu küme budur; `;`, tırnak, parantez vb. YASAKTIR.
var reIniLine = regexp.MustCompile(`^[a-zA-Z0-9_.\[\]-]+\s*=\s*[a-zA-Z0-9./:+_\-, ]{0,255}$`)

// validateIniContent, php.ini içeriğini satır satır denetler. Yorum (#)
// ve boş satırlar serbesttir; diğer her satır reIniLine'a uymalıdır.
func validateIniContent(content string) error {
	if len(content) > phpIniLimit {
		return errors.New("php.ini boyutu 64 KiB sınırını aşıyor")
	}
	for i, line := range strings.Split(content, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
			continue
		}
		if !reIniLine.MatchString(t) {
			return fmt.Errorf("php.ini satır %d geçersiz", i+1)
		}
	}
	return nil
}

func iniPathFor(cfg *runtimeCfg, siteID string) string {
	return path.Join(cfg.sitesRoot, siteID, "conf", "php.ini")
}

// opPHPInstallIni, site php.ini dosyasını doğrulayıp yazar (site conf dizininde,
// site kullanıcısına ait).
func opPHPInstallIni(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		Site    string `json:"site"`
		Content string `json:"content"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("php.install_ini: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return nil, nil, errors.New("php.install_ini: site kimliği geçersiz")
	}
	if err := cfg.registry.VerifySiteBinding(a.Site, "www-"+a.Site, ""); err != nil {
		return nil, nil, fmt.Errorf("php.install_ini: %w", err)
	}
	if err := validateIniContent(a.Content); err != nil {
		return nil, nil, fmt.Errorf("php.install_ini: %w", err)
	}
	target := iniPathFor(cfg, a.Site)
	siteUser := "www-" + a.Site
	chown, _ := bin("chown")
	p := &plan{}
	p.mkdirMode(path.Dir(target), 0o750)
	p.write(fileWrite{path: target, content: a.Content, mode: 0o640})
	// Root owns conf/ and php.ini (0750/0640 root:www-<site>) so worker reads cleanly
	// without allowing the tenant user to swap php.ini for a symlink.
	p.exec(chown, "-h", "root:"+siteUser, path.Dir(target))
	p.exec(chown, "-h", "root:"+siteUser, target)
	return p, map[string]any{"site": a.Site, "path": target}, nil
}

// opPHPReadIni reads the site's php.ini without following symlinks.
func opPHPReadIni(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		Site string `json:"site"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("php.read_ini: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return nil, nil, errors.New("php.read_ini: site kimliği geçersiz")
	}
	b, err := readRegularNoFollow(iniPathFor(cfg, a.Site), phpIniLimit)
	if errors.Is(err, os.ErrNotExist) {
		return &plan{}, map[string]any{"site": a.Site, "content": ""}, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("php.read_ini: %w", err)
	}
	if len(b) > phpIniLimit {
		return nil, nil, errors.New("php.read_ini: php.ini exceeds size limit")
	}
	return &plan{}, map[string]any{"site": a.Site, "content": string(b)}, nil
}

func opServerServices(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	p := &plan{}
	out := map[string]string{}
	systemctl, _ := bin("systemctl")
	services := []string{"lshttpd", "litehttpd-firewalld", "mariadb", "firewalld", "fail2ban", "sshd"}
	for _, svc := range services {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cmd := exec.CommandContext(ctx, systemctl, "is-active", svc)
		err := cmd.Run()
		cancel()
		if err == nil {
			out[svc] = "active"
		} else {
			out[svc] = "inactive"
		}
	}
	// Preserve "lsws" alias for frontend compatibility.
	out["lsws"] = out["lshttpd"]
	return p, out, nil
}

func opServerAction(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		Action string `json:"action"`
		Target string `json:"target"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, err
	}
	if a.Action != "restart" && a.Action != "stop" && a.Action != "start" && a.Action != "reload" {
		return nil, nil, fmt.Errorf("server.action: invalid action %q", a.Action)
	}
	targetMap := map[string]string{
		"lsws":                "lshttpd",
		"lshttpd":             "lshttpd",
		"litehttpd-firewalld": "litehttpd-firewalld",
		"mariadb":             "mariadb",
		"firewalld":           "firewalld",
		"fail2ban":            "fail2ban",
	}
	unit, ok := targetMap[a.Target]
	if !ok {
		return nil, nil, fmt.Errorf("server.action: disallowed target %q", a.Target)
	}
	systemctl, _ := bin("systemctl")
	p := &plan{}
	p.exec(systemctl, a.Action, unit)
	return p, map[string]string{"status": "ok", "unit": unit}, nil
}

// --- EL9/EL10 Firewall Management (firewalld via firewall-cmd) ---

var rePort = regexp.MustCompile(`^[0-9]{1,5}$`)

func validatePort(p int) error {
	if p < 1 || p > 65535 {
		return fmt.Errorf("geçersiz port: %d (1-65535 arası olmalı)", p)
	}
	return nil
}

// opFirewallList reads open ports from firewalld (read-only query).
func opFirewallList(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	type Rule struct {
		Port    int    `json:"port"`
		Proto   string `json:"proto"`
		Comment string `json:"comment"`
	}
	fwCmd, _ := bin("firewall-cmd")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, fwCmd, "--list-ports").CombinedOutput()
	if err != nil {
		return &plan{}, map[string]any{"rules": []Rule{}, "raw": "", "backend": "firewalld"}, nil
	}
	rawStr := strings.TrimSpace(string(out))
	rules := []Rule{}
	for _, tok := range strings.Fields(rawStr) {
		parts := strings.SplitN(tok, "/", 2)
		if len(parts) != 2 {
			continue
		}
		port, err := strconv.Atoi(parts[0])
		if err != nil || validatePort(port) != nil {
			continue
		}
		proto := parts[1]
		if proto != "tcp" && proto != "udp" {
			continue
		}
		rules = append(rules, Rule{Port: port, Proto: proto, Comment: "firewalld"})
	}
	return &plan{}, map[string]any{"rules": rules, "raw": rawStr, "backend": "firewalld"}, nil
}

// opFirewallRuleAdd opens a port permanently and immediately via firewall-cmd.
func opFirewallRuleAdd(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		Port    int    `json:"port"`
		Proto   string `json:"proto"`
		Comment string `json:"comment"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, err
	}
	if err := validatePort(a.Port); err != nil {
		return nil, nil, err
	}
	if a.Proto != "tcp" && a.Proto != "udp" {
		return nil, nil, fmt.Errorf("geçersiz protokol: %q (tcp|udp)", a.Proto)
	}
	comment := strings.TrimSpace(a.Comment)
	if len(comment) > 64 {
		return nil, nil, errors.New("yorum 64 karakteri geçemez")
	}
	if matched, _ := regexp.MatchString(`^[a-zA-Z0-9 _\-]*$`, comment); !matched {
		return nil, nil, errors.New("yorum geçersiz karakter içeriyor")
	}

	fwCmd, _ := bin("firewall-cmd")
	spec := fmt.Sprintf("%d/%s", a.Port, a.Proto)
	p := &plan{}
	p.exec(fwCmd, "--permanent", "--add-port="+spec)
	p.exec(fwCmd, "--add-port="+spec)
	return p, map[string]any{"added": a.Port, "proto": a.Proto, "backend": "firewalld"}, nil
}

// opFirewallRuleDelete closes a port permanently and immediately via firewall-cmd.
// Protected ports (22, 80, 443) cannot be deleted.
func opFirewallRuleDelete(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		Port  int    `json:"port"`
		Proto string `json:"proto"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, err
	}
	if err := validatePort(a.Port); err != nil {
		return nil, nil, err
	}
	if a.Proto != "tcp" && a.Proto != "udp" {
		return nil, nil, fmt.Errorf("geçersiz protokol: %q", a.Proto)
	}
	protected := map[int]bool{22: true, 80: true, 443: true}
	if protected[a.Port] {
		return nil, nil, fmt.Errorf("port %d silinemez: sistem tarafından korunan port", a.Port)
	}
	fwCmd, _ := bin("firewall-cmd")
	spec := fmt.Sprintf("%d/%s", a.Port, a.Proto)
	p := &plan{}
	p.exec(fwCmd, "--permanent", "--remove-port="+spec)
	p.exec(fwCmd, "--remove-port="+spec)
	return p, map[string]any{"deleted": a.Port, "proto": a.Proto, "backend": "firewalld"}, nil
}

// opSSHPortChange updates the SSH listening port safely via firewalld + an
// sshd_config.d drop-in validated by sshd -t -f before installation.
func opSSHPortChange(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		NewPort int `json:"new_port"`
		OldPort int `json:"old_port"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, err
	}
	if err := validatePort(a.NewPort); err != nil {
		return nil, nil, fmt.Errorf("yeni port: %w", err)
	}
	if err := validatePort(a.OldPort); err != nil {
		return nil, nil, fmt.Errorf("eski port: %w", err)
	}
	if a.NewPort == a.OldPort {
		return nil, nil, errors.New("yeni port eski portla aynı")
	}
	if a.NewPort == 80 || a.NewPort == 443 {
		return nil, nil, fmt.Errorf("port %d HTTP/HTTPS için ayrılmış, SSH için kullanılamaz", a.NewPort)
	}

	fwCmd, _ := bin("firewall-cmd")
	sshd, _ := bin("sshd")
	systemctl, _ := bin("systemctl")

	dropInTmp := path.Join(cfg.stageDir, "90-llstack-port.conf.tmp")
	checkTmp := path.Join(cfg.stageDir, "sshd-port-check.conf.tmp")
	dropInDst := "/etc/ssh/sshd_config.d/90-llstack-port.conf"

	dropInContent := fmt.Sprintf("# Managed by LLStack Panel — SSH port override\nPort %d\n", a.NewPort)
	checkContent := fmt.Sprintf("Port %d\nInclude /etc/ssh/sshd_config\n", a.NewPort)
	spec := fmt.Sprintf("%d/tcp", a.NewPort)

	p := &plan{}
	p.exec(fwCmd, "--permanent", "--add-port="+spec)
	p.exec(fwCmd, "--add-port="+spec)
	p.mkdirMode(cfg.stageDir, 0o700)
	p.write(fileWrite{path: dropInTmp, content: dropInContent, mode: 0o600})
	p.write(fileWrite{path: checkTmp, content: checkContent, mode: 0o600})
	p.exec(sshd, "-t", "-f", checkTmp)
	p.mkdirMode("/etc/ssh/sshd_config.d", 0o755)
	p.copy(fileCopy{src: dropInTmp, dst: dropInDst, mode: 0o600})
	p.remove(dropInTmp)
	p.remove(checkTmp)
	p.exec(systemctl, "reload", "sshd")
	// Close the superseded SSH port only AFTER sshd successfully reloaded on NewPort.
	if a.OldPort != 80 && a.OldPort != 443 {
		oldSpec := fmt.Sprintf("%d/tcp", a.OldPort)
		p.execBestEffort(fwCmd, "--permanent", "--remove-port="+oldSpec)
		p.execBestEffort(fwCmd, "--remove-port="+oldSpec)
	}

	return p, map[string]any{"new_port": a.NewPort, "old_port": a.OldPort, "config": dropInDst}, nil
}

// opPanelPortChange updates LLStack Panel listen address in llstack.yaml.
func opPanelPortChange(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		NewPort int `json:"new_port"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, err
	}
	if err := validatePort(a.NewPort); err != nil {
		return nil, nil, fmt.Errorf("panel port: %w", err)
	}
	if a.NewPort == 80 || a.NewPort == 443 {
		return nil, nil, fmt.Errorf("port %d HTTP/HTTPS için ayrılmış", a.NewPort)
	}

	fwCmd, _ := bin("firewall-cmd")
	systemctl, _ := bin("systemctl")
	spec := fmt.Sprintf("%d/tcp", a.NewPort)

	p := &plan{}
	p.exec(fwCmd, "--permanent", "--add-port="+spec)
	p.exec(fwCmd, "--add-port="+spec)

	yamlPath := "/etc/llstack/llstack.yaml"
	data, err := readRegularNoFollow(yamlPath, 256<<10)
	if err != nil {
		return nil, nil, fmt.Errorf("config okunamadı: %w", err)
	}
	reListenAddr := regexp.MustCompile(`(?m)(^listen:\s*\n(?:[ \t]+[^\n]*\n)*?[ \t]+address:\s*)"[^"]*"`)
	if !reListenAddr.Match(data) {
		return nil, nil, errors.New("listen.address field not found in llstack.yaml")
	}
	updated := reListenAddr.ReplaceAll(data, []byte(fmt.Sprintf(`${1}"127.0.0.1:%d"`, a.NewPort)))
	p.write(fileWrite{path: yamlPath + ".llstack-bak", content: string(data), mode: 0o640})
	p.write(fileWrite{path: yamlPath, content: string(updated), mode: 0o640})

	p.exec(systemctl, "restart", "llstack")

	return p, map[string]any{"new_port": a.NewPort}, nil
}
