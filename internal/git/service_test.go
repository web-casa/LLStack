package git

import (
	"context"
	"encoding/base64"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/web-casa/llstack-panel/internal/crypto"
	"github.com/web-casa/llstack-panel/internal/store"
)

type fakePriv struct {
	mu      sync.Mutex
	calls   int
	scripts []string
	delay   time.Duration
	err     error
}

func (f *fakePriv) Call(_ context.Context, op string, args map[string]any) (map[string]any, error) {
	if f.delay > 0 {
		time.Sleep(f.delay)
	}
	f.mu.Lock()
	f.calls++
	if b64, ok := args["script_b64"].(string); ok {
		if dec, err := base64.StdEncoding.DecodeString(b64); err == nil {
			f.scripts = append(f.scripts, string(dec))
		}
	}
	f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	return map[string]any{"output": "ok"}, nil
}

func TestValidateConfigRejectsInjectionAndSSRF(t *testing.T) {
	bad := []struct {
		repo, branch, path string
	}{
		{"", "main", "/"},
		{"file:///etc/passwd", "main", "/"},
		{"http://github.com/org/repo.git", "main", "/"},
		{"https://127.0.0.1/org/repo.git", "main", "/"},
		{"https://localhost/org/repo.git", "main", "/"},
		{"https://169.254.169.254/latest/meta-data", "main", "/"},
		{"--upload-pack=id", "main", "/"},
		{"https://github.com/org/repo.git;id", "main", "/"},
		{"https://github.com/org/repo.git", "main;id", "/"},
		{"https://github.com/org/repo.git", "-bad", "/"},
		{"https://github.com/org/repo.git", "a..b", "/"},
		{"https://github.com/org/repo.git", "main", "/../etc"},
	}
	for _, tc := range bad {
		if err := ValidateConfig(tc.repo, tc.branch, tc.path); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("expected ErrInvalidConfig for (%q, %q, %q), got %v", tc.repo, tc.branch, tc.path, err)
		}
	}

	good := []struct {
		repo, branch, path string
	}{
		{"https://github.com/web-casa/LLStack.git", "v2", "/"},
		{"https://x-access-token:tok123@github.com/web-casa/LLStack.git", "release/2.0", "/app"},
		{"git@github.com:web-casa/LLStack.git", "main", "/public"},
		{"ssh://git@github.com/web-casa/LLStack.git", "feat_1.2", "/"},
	}
	for _, tc := range good {
		if err := ValidateConfig(tc.repo, tc.branch, tc.path); err != nil {
			t.Errorf("expected valid config for (%q, %q, %q), got %v", tc.repo, tc.branch, tc.path, err)
		}
	}
}

func TestDeployQuotingEncryptionConcurrencyAndRedaction(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertSite(ctx, store.Site{ID: "site001", Name: "example.com", Status: "active"}); err != nil {
		t.Fatal(err)
	}

	key, _ := crypto.GenerateKey()
	cipher, err := crypto.New(key)
	if err != nil {
		t.Fatal(err)
	}
	secretURL := "https://x-access-token:supersecretpat@github.com/web-casa/demo.git"
	encURL, err := cipher.EncryptSetting(secretURL)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertGitDeployment(ctx, &store.GitDeployment{
		ID:            "gd1",
		SiteID:        "site001",
		RepoURL:       encURL,
		Branch:        "release/2.0",
		DeployPath:    "/",
		WebhookSecret: "0123456789abcdef0123456789abcdef",
		DeployScript:  "echo done",
		Status:        "pending",
	}); err != nil {
		t.Fatal(err)
	}

	fp := &fakePriv{delay: 50 * time.Millisecond}
	svc := NewService(st, fp, nil)
	svc.SetCipher(cipher)

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- svc.Deploy(ctx, "site001")
		}()
	}
	wg.Wait()
	close(errs)

	var okCount, busyCount int
	for e := range errs {
		if e == nil {
			okCount++
		} else if errors.Is(e, ErrDeployRunning) {
			busyCount++
		} else {
			t.Fatalf("unexpected deploy err: %v", e)
		}
	}
	if okCount != 1 || busyCount != 1 {
		t.Fatalf("expected 1 success + 1 ErrDeployRunning, got ok=%d busy=%d", okCount, busyCount)
	}

	if len(fp.scripts) != 1 {
		t.Fatalf("expected 1 script execution, got %d", len(fp.scripts))
	}
	if !strings.Contains(fp.scripts[0], "git clone --branch 'release/2.0' -- '"+secretURL+"' .") {
		t.Fatalf("expected single-quoted git clone with -- separator, got:\n%s", fp.scripts[0])
	}

	// Verify credential redaction on error return.
	fp.delay = 0
	fp.err = errors.New("fatal: could not read " + secretURL)
	err = svc.Deploy(ctx, "site001")
	if err == nil {
		t.Fatal("expected deploy error")
	}
	if strings.Contains(err.Error(), "supersecretpat") {
		t.Fatalf("deploy error leaked plaintext PAT: %v", err)
	}
}
