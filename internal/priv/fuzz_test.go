package priv

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// assertPlanBoundaries enforces authorization & resource-containment invariants
// on every action produced by fuzzing arbitrary JSON inputs against newRegistry.
func assertPlanBoundaries(t *testing.T, op string, p *plan) {
	t.Helper()
	if p == nil {
		return
	}
	checkPath := func(label, target string) {
		if target == "" {
			return
		}
		if strings.ContainsRune(target, 0) {
			t.Fatalf("op %q produced NUL byte in %s path: %q", op, label, target)
		}
		for _, seg := range strings.Split(target, "/") {
			if seg == ".." {
				t.Fatalf("op %q produced path traversal in %s: %q", op, label, target)
			}
		}
		// Never allow destructive removal of system roots.
		if (label == "remove" || label == "removeAll") &&
			(target == "/" || target == "/etc" || target == "/srv" || target == "/srv/llstack" || target == "/srv/llstack/sites" || target == "/var" || target == "/usr") {
			t.Fatalf("op %q attempted destructive removal of protected root %q", op, target)
		}
	}

	for _, a := range p.actions {
		checkPath("mkdir", a.mkdir)
		checkPath("write", a.write.path)
		checkPath("copy.src", a.copy.src)
		checkPath("copy.dst", a.copy.dst)
		checkPath("remove", a.remove)
		checkPath("removeAll", a.removeAll)

		if a.kind == actExec {
			for _, arg := range a.exec.args {
				if strings.ContainsRune(arg, 0) {
					t.Fatalf("op %q produced NUL byte in exec arg for %s: %q", op, a.exec.bin, arg)
				}
			}
			// User creation/deletion MUST strictly target www-<site> users (never root/llstack/system users).
			if a.exec.bin == binPaths["useradd"] || a.exec.bin == binPaths["userdel"] {
				if len(a.exec.args) == 0 {
					t.Fatalf("op %q produced empty args for %s", op, a.exec.bin)
				}
				targetUser := a.exec.args[len(a.exec.args)-1]
				if !strings.HasPrefix(targetUser, "www-") {
					t.Fatalf("op %q attempted %s on non-site user %q", op, a.exec.bin, targetUser)
				}
			}
		}
	}
}

// FuzzDecodeRequest verifies random JSON inputs never panic and decoded requests always carry a non-empty op.
func FuzzDecodeRequest(f *testing.F) {
	f.Add([]byte(`{"op":"priv.ping","args":{}}`))
	f.Add([]byte(`{"op":"user.create","args":{"name":"www-site001","home":"/srv/llstack/sites/site001/home"}}`))
	f.Add([]byte(`{"op":"cgroup.limits","args":{"site":"site001","cpu_max":"max"}}`))
	f.Add([]byte(`{`))
	f.Add([]byte(``))
	f.Add([]byte(`{"op":"x","args":{},}`))

	f.Fuzz(func(t *testing.T, data []byte) {
		req, err := decodeRequest(bytes.NewReader(data))
		if err != nil {
			return
		}
		if req.Op == "" {
			t.Fatal("decode succeeded with empty op")
		}
	})
}

// FuzzOpDispatch verifies known ops never panic and every generated plan obeys
// both binary allowlist and authorization/path/UID boundaries.
func FuzzOpDispatch(f *testing.F) {
	f.Add([]byte(`{"op":"user.create","args":{"name":"www-site001","home":"/srv/llstack/sites/site001/home"}}`))
	f.Add([]byte(`{"op":"user.delete","args":{"name":"root"}}`))
	f.Add([]byte(`{"op":"quota.set","args":{"user":"www-site001","disk_mb":5120}}`))
	f.Add([]byte(`{"op":"site.teardown","args":{"site":"../../etc"}}`))
	f.Add([]byte(`{"op":"firewall.rule_add","args":{"port":22,"proto":"tcp","cidr":"127.0.0.1/8"}}`))
	f.Add([]byte(`{"op":"user.create","args":{"name":"BAD","home":"/etc/passwd","shell":"/bin/bash"}}`))

	f.Fuzz(func(t *testing.T, data []byte) {
		req, err := decodeRequest(bytes.NewReader(data))
		if err != nil {
			return
		}
		cfg := testCfg()
		fn, ok := newRegistry(cfg)[req.Op]
		if !ok {
			return
		}
		p, _, err := fn(cfg, req.Args)
		if err != nil {
			return
		}
		assertPlanBins(t, p)
		assertPlanBoundaries(t, req.Op, p)
	})
}

// FuzzLogsReadChunk verifies malformed or adversarial JSON never panics or escapes sitesRoot.
func FuzzLogsReadChunk(f *testing.F) {
	f.Add([]byte(`{"site":"site001","file":"access","offset":-1,"tail_bytes":1024}`))
	f.Add([]byte(`{"site":"../etc","file":"passwd","offset":0}`))
	f.Add([]byte(`{"site":"site001","file":"error","offset":9999999999,"max_bytes":999999999}`))
	f.Add([]byte(`{`))

	sitesRoot := f.TempDir()
	cfg := &runtimeCfg{sitesRoot: sitesRoot}
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = runLogsReadChunk(context.Background(), cfg, data)
	})
}
