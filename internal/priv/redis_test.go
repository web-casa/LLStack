package priv

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRedisApplyPlanHardened(t *testing.T) {
	cfg := testCfg()
	cfg.redisServerBin = "/usr/bin/valkey-server"
	cfg.systemdDir = "/etc/systemd/system"
	raw, _ := json.Marshal(map[string]any{
		"site":          "site001",
		"max_memory_mb": 256,
		"password":      "ValkeyStrongPass_2026!",
	})
	// '!' is rejected by reRedisPassword — verify strict character set.
	if _, _, err := opRedisApply(cfg, raw); err == nil {
		t.Fatal("expected password with '!' to be rejected")
	}

	secret := "ValkeyStrongPass_2026abc"
	raw, _ = json.Marshal(map[string]any{
		"site":          "site001",
		"max_memory_mb": 256,
		"password":      secret,
	})
	p, data, err := opRedisApply(cfg, raw)
	if err != nil {
		t.Fatalf("opRedisApply: %v", err)
	}
	assertPlanBins(t, p)

	m := data.(map[string]any)
	if m["backend"] != "valkey" || m["service"] != "llstack-redis-site001.service" || m["slice"] != "llstack-site-site001.slice" {
		t.Fatalf("unexpected data: %+v", m)
	}
	// Password must NEVER be echoed in response metadata.
	dataJSON, _ := json.Marshal(m)
	if strings.Contains(string(dataJSON), secret) {
		t.Fatalf("password leaked into redis.apply response: %s", string(dataJSON))
	}

	var confText, unitText string
	for _, act := range p.actions {
		if act.kind == actWrite {
			if strings.HasSuffix(act.write.path, "redis.conf") {
				confText = act.write.content
				if act.write.mode != 0o640 {
					t.Errorf("redis.conf mode expected 0640, got %o", act.write.mode)
				}
			}
			if strings.HasSuffix(act.write.path, ".service") {
				unitText = act.write.content
			}
		}
	}
	for _, want := range []string{
		"port 0",
		"unixsocket /run/llstack/redis/site001/redis.sock",
		"unixsocketperm 770",
		"maxmemory 256mb",
		"requirepass " + secret,
		`rename-command FLUSHALL ""`,
		`rename-command CONFIG ""`,
		`rename-command MODULE ""`,
	} {
		if !strings.Contains(confText, want) {
			t.Errorf("redis.conf missing %q:\n%s", want, confText)
		}
	}
	for _, want := range []string{
		"User=www-site001",
		"Group=www-site001",
		"Slice=llstack-site-site001.slice",
		"RuntimeDirectory=llstack/redis/site001",
		"RuntimeDirectoryMode=0750",
		"PrivateNetwork=yes",
		"NoNewPrivileges=yes",
		"ProtectSystem=strict",
		"RestrictSUIDSGID=yes",
		"ExecStart=/usr/bin/valkey-server /srv/llstack/sites/site001/conf/redis.conf",
	} {
		if !strings.Contains(unitText, want) {
			t.Errorf("systemd unit missing %q:\n%s", want, unitText)
		}
	}
}

func TestRedisRemovePlan(t *testing.T) {
	cfg := testCfg()
	raw, _ := json.Marshal(map[string]any{"site": "site001"})
	p, data, err := opRedisRemove(cfg, raw)
	if err != nil {
		t.Fatalf("opRedisRemove: %v", err)
	}
	assertPlanBins(t, p)
	m := data.(map[string]any)
	if m["removed"] != true {
		t.Fatalf("expected removed=true, got %+v", m)
	}
}

func TestRedisApplyRejectsBadInputs(t *testing.T) {
	cfg := testCfg()
	cfg.redisServerBin = "/usr/bin/redis-server"
	cases := []map[string]any{
		{"site": "../evil", "max_memory_mb": 128, "password": "ValidPassword123456"},
		{"site": "site001", "max_memory_mb": 4, "password": "ValidPassword123456"},
		{"site": "site001", "max_memory_mb": 99999, "password": "ValidPassword123456"},
		{"site": "site001", "max_memory_mb": 128, "password": "short"},
		{"site": "site001", "max_memory_mb": 128, "password": "pass\nport 6379\n#123456"},
	}
	for _, c := range cases {
		raw, _ := json.Marshal(c)
		if _, _, err := opRedisApply(cfg, raw); err == nil {
			t.Errorf("expected error for invalid redis.apply payload: %+v", c)
		}
	}
}
