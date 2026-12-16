package priv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"regexp"
	"strings"
	"time"

	goredis "github.com/redis/go-redis/v9"
)

const (
	defaultRedisRunDir  = "/run/llstack/redis"
	minRedisMemoryMB    = 16
	maxRedisMemoryMB    = 16384
	defaultRedisMemMB   = 128
	maxRedisConfBytes   = 64 << 10
)

var reRedisPassword = regexp.MustCompile(`^[A-Za-z0-9._:@+=\-]{16,128}$`)

func (c *runtimeCfg) getRedisRunDir() string {
	if c != nil && c.redisRunDir != "" {
		return c.redisRunDir
	}
	return defaultRedisRunDir
}

// detectRedisServer locates Valkey (preferred on EL9/EL10) or Redis server binary.
func detectRedisServer(cfg *runtimeCfg) (backend string, binPath string) {
	if cfg != nil && cfg.redisServerBin != "" {
		if strings.Contains(cfg.redisServerBin, "valkey") {
			return "valkey", cfg.redisServerBin
		}
		return "redis", cfg.redisServerBin
	}
	for _, cand := range []struct {
		backend string
		path    string
	}{
		{"valkey", "/usr/bin/valkey-server"},
		{"valkey", "/usr/sbin/valkey-server"},
		{"redis", "/usr/bin/redis-server"},
		{"redis", "/usr/sbin/redis-server"},
	} {
		if fi, err := os.Stat(cand.path); err == nil && !fi.IsDir() {
			return cand.backend, cand.path
		}
	}
	return "", ""
}

func redisServiceName(siteID string) string {
	return "llstack-redis-" + siteID + ".service"
}

func redisConfPath(cfg *runtimeCfg, siteID string) string {
	return path.Join(cfg.sitesRoot, siteID, "conf", "redis.conf")
}

func redisDataDir(cfg *runtimeCfg, siteID string) string {
	return path.Join(cfg.sitesRoot, siteID, "redis")
}

func redisSocketPath(cfg *runtimeCfg, siteID string) string {
	return path.Join(cfg.getRedisRunDir(), siteID, "redis.sock")
}

// buildRedisConfig renders a hardened per-site Valkey/Redis configuration:
//   - TCP disabled (port 0) — Unix socket only inside 0750 www-<site>:www-<site> dir
//   - requirepass enforced
//   - dangerous admin/persistence/module commands disabled via rename-command ""
func buildRedisConfig(siteID, dataDir, sockPath, password string, maxMemoryMB int) string {
	var sb strings.Builder
	sb.WriteString("# Managed by LLStack Panel (per-site isolated Valkey/Redis)\n")
	sb.WriteString("bind 127.0.0.1\n")
	sb.WriteString("port 0\n")
	sb.WriteString("protected-mode yes\n")
	fmt.Fprintf(&sb, "unixsocket %s\n", sockPath)
	sb.WriteString("unixsocketperm 770\n")
	sb.WriteString("daemonize no\n")
	sb.WriteString("supervised no\n")
	fmt.Fprintf(&sb, "dir %s\n", dataDir)
	sb.WriteString("save \"\"\n")
	sb.WriteString("appendonly no\n")
	fmt.Fprintf(&sb, "maxmemory %dmb\n", maxMemoryMB)
	sb.WriteString("maxmemory-policy allkeys-lru\n")
	fmt.Fprintf(&sb, "requirepass %s\n", password)
	for _, cmd := range []string{
		"FLUSHALL", "CONFIG", "DEBUG", "SHUTDOWN",
		"SLAVEOF", "REPLICAOF", "MODULE", "SAVE", "BGSAVE", "BGREWRITEAOF",
	} {
		fmt.Fprintf(&sb, "rename-command %s \"\"\n", cmd)
	}
	return sb.String()
}

// buildRedisUnit renders a hardened systemd unit strictly confined to the site's
// UID, GID, per-site slice (llstack-site-<site>.slice), and PrivateNetwork=yes.
func buildRedisUnit(siteID, backend, serverBin, confPath, dataDir string) string {
	siteUser := "www-" + siteID
	sliceName := siteSliceName(siteID)
	var sb strings.Builder
	fmt.Fprintf(&sb, "[Unit]\nDescription=LLStack Per-Site Cache (%s, Site: %s)\nAfter=network.target %s\n\n", backend, siteID, sliceName)
	sb.WriteString("[Service]\n")
	sb.WriteString("Type=simple\n")
	fmt.Fprintf(&sb, "User=%s\n", siteUser)
	fmt.Fprintf(&sb, "Group=%s\n", siteUser)
	fmt.Fprintf(&sb, "Slice=%s\n", sliceName)
	fmt.Fprintf(&sb, "RuntimeDirectory=llstack/redis/%s\n", siteID)
	sb.WriteString("RuntimeDirectoryMode=0750\n")
	fmt.Fprintf(&sb, "ExecStart=%s %s\n", serverBin, confPath)
	sb.WriteString("Restart=on-failure\n")
	sb.WriteString("RestartSec=2s\n")
	sb.WriteString("PrivateNetwork=yes\n")
	sb.WriteString("NoNewPrivileges=yes\n")
	sb.WriteString("PrivateTmp=yes\n")
	sb.WriteString("ProtectSystem=strict\n")
	sb.WriteString("ProtectHome=no\n")
	sb.WriteString("RestrictSUIDSGID=yes\n")
	fmt.Fprintf(&sb, "ReadWritePaths=%s\n\n", dataDir)
	sb.WriteString("[Install]\nWantedBy=multi-user.target\n")
	return sb.String()
}

// opRedisApply creates/updates a per-site Valkey/Redis instance bound to the tenant UID and slice.
func opRedisApply(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		Site        string `json:"site"`
		MaxMemoryMB int    `json:"max_memory_mb"`
		Password    string `json:"password"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("redis.apply: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return nil, nil, errors.New("redis.apply: invalid site id")
	}
	if err := cfg.registry.VerifySiteBinding(a.Site, "www-"+a.Site, ""); err != nil {
		return nil, nil, fmt.Errorf("redis.apply: %w", err)
	}
	if a.MaxMemoryMB == 0 {
		a.MaxMemoryMB = defaultRedisMemMB
	}
	if a.MaxMemoryMB < minRedisMemoryMB || a.MaxMemoryMB > maxRedisMemoryMB {
		return nil, nil, fmt.Errorf("redis.apply: max_memory_mb must be %d..%d", minRedisMemoryMB, maxRedisMemoryMB)
	}
	if !reRedisPassword.MatchString(a.Password) {
		return nil, nil, errors.New("redis.apply: password must be 16..128 safe ASCII characters")
	}

	backend, serverBin := detectRedisServer(cfg)
	if serverBin == "" {
		return nil, nil, errors.New("redis.apply: neither valkey-server nor redis-server is installed on this host")
	}

	siteUser := "www-" + a.Site
	confPath := redisConfPath(cfg, a.Site)
	confDir := path.Dir(confPath)
	dataDir := redisDataDir(cfg, a.Site)
	sockPath := redisSocketPath(cfg, a.Site)
	svcName := redisServiceName(a.Site)
	unitPath := path.Join(cfg.getSystemdDir(), svcName)

	confContent := buildRedisConfig(a.Site, dataDir, sockPath, a.Password, a.MaxMemoryMB)
	unitContent := buildRedisUnit(a.Site, backend, serverBin, confPath, dataDir)

	chown, _ := bin("chown")
	systemctl, _ := bin("systemctl")
	restorecon, _ := bin("restorecon")

	p := &plan{}
	p.mkdirMode(cfg.getRedisRunDir(), 0o755)
	p.mkdirMode(confDir, 0o750)
	p.mkdirMode(dataDir, 0o750)
	p.write(fileWrite{path: confPath, content: confContent, mode: 0o640})
	// Root owns conf/ and redis.conf (0750/0640 root:www-<site>) so the tenant cannot alter maxmemory or commands.
	p.exec(chown, "-h", "root:"+siteUser, confDir)
	p.exec(chown, "-h", "root:"+siteUser, confPath)
	p.exec(chown, "-h", siteUser+":"+siteUser, dataDir)
	// Apply least-privilege SELinux types (llstack_redis_conf_t & llstack_redis_var_lib_t) on SELinux-enabled hosts.
	// Note: restorecon does not follow symlinks by default; -F forces type correction and -RF handles dataDir contents.
	p.execBestEffort(restorecon, "-F", confPath)
	p.execBestEffort(restorecon, "-RF", dataDir)
	p.write(fileWrite{path: unitPath, content: unitContent, mode: 0o644})
	p.exec(systemctl, "daemon-reload")
	p.exec(systemctl, "enable", "--now", svcName)
	p.exec(systemctl, "restart", svcName)

	// Never echo password in response/log payload.
	return p, map[string]any{
		"site":          a.Site,
		"backend":       backend,
		"service":       svcName,
		"slice":         siteSliceName(a.Site),
		"socket_path":   sockPath,
		"max_memory_mb": a.MaxMemoryMB,
	}, nil
}

// opRedisRemove disables, stops, and cleans up a site's per-user Valkey/Redis instance.
func opRedisRemove(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		Site string `json:"site"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("redis.remove: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return nil, nil, errors.New("redis.remove: invalid site id")
	}
	if err := cfg.registry.VerifySiteBinding(a.Site, "www-"+a.Site, ""); err != nil {
		return nil, nil, fmt.Errorf("redis.remove: %w", err)
	}

	svcName := redisServiceName(a.Site)
	unitPath := path.Join(cfg.getSystemdDir(), svcName)
	confPath := redisConfPath(cfg, a.Site)
	dataDir := redisDataDir(cfg, a.Site)
	sockDir := path.Join(cfg.getRedisRunDir(), a.Site)

	systemctl, _ := bin("systemctl")
	p := &plan{}
	p.execBestEffort(systemctl, "disable", "--now", "--no-block", svcName)
	p.remove(unitPath)
	p.remove(confPath)
	p.removeAll(dataDir)
	p.removeAll(sockDir)
	p.exec(systemctl, "daemon-reload")

	return p, map[string]any{
		"site":     a.Site,
		"service":  svcName,
		"data_dir": dataDir,
		"removed":  true,
	}, nil
}

// opRedisStatus inspects live status of a site's per-user Valkey/Redis instance
// and optionally executes a pure-Go go-redis/v9 PING over its Unix socket.
func opRedisStatus(cfg *runtimeCfg, raw json.RawMessage) (*plan, any, error) {
	var a struct {
		Site string `json:"site"`
		Ping bool   `json:"ping"`
	}
	if err := strictDecode(raw, &a); err != nil {
		return nil, nil, fmt.Errorf("redis.status: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return nil, nil, errors.New("redis.status: invalid site id")
	}
	if err := cfg.registry.VerifySiteBinding(a.Site, "www-"+a.Site, ""); err != nil {
		return nil, nil, fmt.Errorf("redis.status: %w", err)
	}

	backend, serverBin := detectRedisServer(cfg)
	svcName := redisServiceName(a.Site)
	sockPath := redisSocketPath(cfg, a.Site)
	active := false
	socketReady := false

	if systemctl, err := bin("systemctl"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		out, err := exec.CommandContext(ctx, systemctl, "is-active", svcName).Output()
		cancel()
		if err == nil && strings.TrimSpace(string(out)) == "active" {
			active = true
		}
	}
	if fi, err := os.Lstat(sockPath); err == nil && fi.Mode()&os.ModeSocket != 0 {
		socketReady = true
	}

	resp := map[string]any{
		"site":         a.Site,
		"available":    serverBin != "",
		"backend":      backend,
		"service":      svcName,
		"slice":        siteSliceName(a.Site),
		"socket_path":  sockPath,
		"active":       active,
		"socket_ready": socketReady,
	}

	if a.Ping && socketReady {
		pw := readRedisPasswordFromConf(redisConfPath(cfg, a.Site))
		pong, latencyMS, pingErr := pingRedisUnixSocket(sockPath, pw)
		resp["pong"] = pong
		resp["latency_ms"] = latencyMS
		if pingErr != nil {
			resp["ping_error"] = pingErr.Error()
		}
	}

	return &plan{}, resp, nil
}

func readRedisPasswordFromConf(confPath string) string {
	raw, err := readRegularNoFollow(confPath, maxRedisConfBytes)
	if err != nil || len(raw) > maxRedisConfBytes {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "requirepass ") {
			return strings.TrimSpace(strings.TrimPrefix(line, "requirepass "))
		}
	}
	return ""
}

func pingRedisUnixSocket(sockPath, password string) (bool, int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	rdb := goredis.NewClient(&goredis.Options{
		Network:      "unix",
		Addr:         sockPath,
		Password:     password,
		DialTimeout:  2 * time.Second,
		ReadTimeout:  2 * time.Second,
		WriteTimeout: 2 * time.Second,
		PoolSize:     1,
	})
	defer rdb.Close()
	start := time.Now()
	pong, err := rdb.Ping(ctx).Result()
	if err != nil {
		return false, time.Since(start).Milliseconds(), err
	}
	return strings.EqualFold(pong, "PONG"), time.Since(start).Milliseconds(), nil
}
