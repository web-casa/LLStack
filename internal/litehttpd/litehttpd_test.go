package litehttpd

import (
	"context"
	"encoding/base64"
	"path/filepath"
	"strings"
	"testing"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/store"
)

func TestBotChallengeRenderMergeAndParse(t *testing.T) {
	cfg := DefaultBotChallenge()
	cfg.Enabled = true
	cfg.Provider = "altcha"
	cfg.Mode = "on-demand"
	cfg.Difficulty = 18
	cfg.Preset = "wp-login"
	cfg.FailLimit = 15
	cfg.ConnLimit = 80
	cfg.Escalate = "firewall"
	cfg.DebugHeader = true
	cfg.ExemptUA = `(?i)(googlebot|bingbot)`

	block, err := RenderBotChallengeBlock(cfg)
	if err != nil {
		t.Fatalf("RenderBotChallengeBlock: %v", err)
	}
	for _, want := range []string{
		"BotChallenge On",
		"BotChallengeMode on-demand",
		"BotChallengeProvider altcha",
		"BotChallengeDifficulty 18",
		"BotChallengePreset wp-login",
		"BotChallengeFailLimit 15",
		"BotChallengeConnLimit 80",
		"BotChallengeEscalate firewall",
		"BotChallengeDebugHeader On",
		`BotChallengeExempt "(?i)(googlebot|bingbot)"`,
	} {
		if !strings.Contains(block, want) {
			t.Errorf("missing %q in:\n%s", want, block)
		}
	}

	userRules := "Header set X-Custom \"1\"\nRewriteEngine On\n"
	merged, err := MergeManagedBlock(userRules, block)
	if err != nil {
		t.Fatalf("MergeManagedBlock: %v", err)
	}
	if !strings.Contains(merged, `Header set X-Custom "1"`) || !strings.Contains(merged, "BotChallenge On") {
		t.Fatalf("merged content lost rules:\n%s", merged)
	}

	parsed := ParseBotChallengeBlock(merged)
	if !parsed.Enabled || parsed.Difficulty != 18 || parsed.Preset != "wp-login" || parsed.ExemptUA != cfg.ExemptUA {
		t.Fatalf("round-trip parse mismatch: %+v", parsed)
	}

	// Disabling removes the managed block cleanly while keeping user rules intact.
	removed, err := MergeManagedBlock(merged, "")
	if err != nil {
		t.Fatalf("MergeManagedBlock remove: %v", err)
	}
	if strings.Contains(removed, "BotChallenge") {
		t.Fatalf("expected managed block removed:\n%s", removed)
	}
	if strings.TrimSpace(removed) != strings.TrimSpace(userRules) {
		t.Fatalf("user rules altered after removal:\ngot:  %q\nwant: %q", removed, userRules)
	}

	// Unclosed managed marker must error instead of truncating user rules.
	if _, err := MergeManagedBlock(blockStart+"\nBotChallenge On\nRewriteEngine On\n", block); err == nil {
		t.Fatal("expected error for unclosed managed block marker")
	}
}

func TestBotChallengeRejectsInjectionAndOutOfBounds(t *testing.T) {
	bad := []BotChallengeConfig{
		{Enabled: true, Mode: "evil"},
		{Enabled: true, Provider: "turnstile"},
		{Enabled: true, Difficulty: 4},
		{Enabled: true, Difficulty: 30},
		{Enabled: true, TTL: 10},
		{Enabled: true, Preset: "unknown"},
		{Enabled: true, Action: "exec"},
		{Enabled: true, Escalate: "root"},
		{Enabled: true, ExemptUA: "bot\"\nRewriteRule .* /etc/passwd"},
		{Enabled: true, ExemptUA: `bot\`},
		{Enabled: true, ExemptUA: "bot\tcontrol"},
		{Enabled: true, ExemptUA: "[unclosed-regex"},
	}
	for i, c := range bad {
		if _, err := c.NormalizeAndValidate(); err == nil {
			t.Errorf("case %d was NOT rejected: %+v", i, c)
		}
	}
}

type fakePriv struct {
	htaccess string
	calls    []string
}

func (f *fakePriv) Call(_ context.Context, op string, args map[string]any) (map[string]any, error) {
	f.calls = append(f.calls, op)
	switch op {
	case "file.op":
		return map[string]any{"content_b64": base64.StdEncoding.EncodeToString([]byte(f.htaccess))}, nil
	case "litehttpd.htaccess_update":
		f.htaccess, _ = args["content"].(string)
		return map[string]any{"passed": true, "bytes": len(f.htaccess)}, nil
	case "litehttpd.audit":
		return map[string]any{"passed": true, "exit_code": 0}, nil
	case "litehttpd.explain":
		return map[string]any{"exit_code": 0, "result": map[string]any{"status": 200}}, nil
	}
	return map[string]any{}, nil
}

func TestServiceSaveBotChallengePreservesUserRulesAndPersists(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}

	fp := &fakePriv{htaccess: "Header set X-Site \"keep\"\n"}
	svc := NewServiceWithCaller(st, fp, audit.New(st))

	cfg := DefaultBotChallenge()
	cfg.Enabled = true
	cfg.DebugHeader = true

	saved, _, err := svc.SaveBotChallenge(context.Background(), "m1test", cfg, "admin", "127.0.0.1")
	if err != nil {
		t.Fatalf("SaveBotChallenge: %v", err)
	}
	if !saved.Enabled {
		t.Fatal("expected enabled=true")
	}
	if !strings.Contains(fp.htaccess, `Header set X-Site "keep"`) || !strings.Contains(fp.htaccess, "BotChallenge On") {
		t.Fatalf("unexpected merged htaccess:\n%s", fp.htaccess)
	}

	got, _, err := svc.GetBotChallenge(context.Background(), "m1test")
	if err != nil || !got.Enabled || !got.DebugHeader {
		t.Fatalf("GetBotChallenge mismatch: %+v err=%v", got, err)
	}
}
