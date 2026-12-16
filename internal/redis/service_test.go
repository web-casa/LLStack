package redis

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/crypto"
	"github.com/web-casa/llstack-panel/internal/site"
	"github.com/web-casa/llstack-panel/internal/store"
)

type fakePriv struct {
	calls []string
	args  []map[string]any
}

func (f *fakePriv) Call(_ context.Context, op string, args map[string]any) (map[string]any, error) {
	f.calls = append(f.calls, op)
	m := args
	f.args = append(f.args, m)
	switch op {
	case "redis.apply":
		return map[string]any{
			"site":          m["site"],
			"backend":       "valkey",
			"service":       "llstack-redis-site001.service",
			"slice":         "llstack-site-site001.slice",
			"socket_path":   "/run/llstack/redis/site001/redis.sock",
			"max_memory_mb": m["max_memory_mb"],
		}, nil
	case "redis.status":
		return map[string]any{
			"available":    true,
			"backend":      "valkey",
			"service":      "llstack-redis-site001.service",
			"slice":        "llstack-site-site001.slice",
			"socket_path":  "/run/llstack/redis/site001/redis.sock",
			"active":       true,
			"socket_ready": true,
			"pong":         true,
			"latency_ms":   float64(1),
		}, nil
	case "redis.remove":
		return map[string]any{"removed": true}, nil
	}
	return map[string]any{}, nil
}

func TestRedisServiceLifecycle(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "redis.db"))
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
		ID: "site001", Name: "example.com", LinuxUser: "www-site001",
		HomeDir: "/srv/llstack/sites/site001/home", Status: "active",
		FeatureFlags: `{}`, Limits: string(limits),
	}); err != nil {
		t.Fatal(err)
	}
	key, _ := crypto.GenerateKey()
	cipher, _ := crypto.New(key)
	fp := &fakePriv{}
	svc := NewService(st, fp, cipher, audit.New(st))

	// Enable
	res, err := svc.Enable(ctx, "site001", 256, false)
	if err != nil {
		t.Fatalf("Enable: %v", err)
	}
	if !res.Enabled || res.Backend != "valkey" || len(res.Password) < 16 {
		t.Fatalf("unexpected Enable result: %+v", res)
	}

	// Password is stored encrypted at rest
	rec, err := st.GetSiteRedis(ctx, "site001")
	if err != nil || rec == nil {
		t.Fatalf("GetSiteRedis: %v", err)
	}
	if rec.PasswordEnc == res.Password || rec.PasswordEnc == "" {
		t.Fatal("password was not encrypted at rest")
	}

	// Reveal password matches
	revealed, err := svc.RevealPassword(ctx, "site001")
	if err != nil || revealed != res.Password {
		t.Fatalf("RevealPassword: got %q err=%v", revealed, err)
	}

	// Get with ping returns live status
	status, err := svc.Get(ctx, "site001", true)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !status.Enabled || !status.Active || !status.Pong || status.SliceName != "llstack-site-site001.slice" {
		t.Fatalf("unexpected status: %+v", status)
	}

	// Disable removes store row and invokes redis.remove
	if err := svc.Disable(ctx, "site001"); err != nil {
		t.Fatalf("Disable: %v", err)
	}
	rec, _ = st.GetSiteRedis(ctx, "site001")
	if rec != nil {
		t.Fatal("expected site_redis row to be deleted")
	}

	// Unknown site fails
	if _, err := svc.Enable(ctx, "missing", 128, false); err == nil {
		t.Fatal("expected error for missing site")
	}
}
