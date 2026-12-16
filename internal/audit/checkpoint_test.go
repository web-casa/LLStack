package audit

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"

	"github.com/web-casa/llstack-panel/internal/store"
)

type testSigner struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newTestSigner(t *testing.T) *testSigner {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &testSigner{pub: pub, priv: priv}
}

func (s *testSigner) SignPayloadWithPublic(domain string, payload []byte) (string, string, string, error) {
	msg := append([]byte(domain+"\x00"), payload...)
	sig := ed25519.Sign(s.priv, msg)
	return "v1", base64.StdEncoding.EncodeToString(s.pub), base64.StdEncoding.EncodeToString(sig), nil
}

func (s *testSigner) VerifyPayload(domain, keyVersion string, payload []byte, sigB64 string) error {
	if keyVersion != "v1" {
		return errors.New("unknown key")
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return err
	}
	msg := append([]byte(domain+"\x00"), payload...)
	if !ed25519.Verify(s.pub, msg, sig) {
		return errors.New("bad sig")
	}
	return nil
}

func (s *testSigner) ActivePublicKeyB64() string {
	return base64.StdEncoding.EncodeToString(s.pub)
}

type memCheckpointStorage struct {
	mu    sync.Mutex
	saved map[string][]byte
}

func (m *memCheckpointStorage) Save(ctx context.Context, name string, r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.saved == nil {
		m.saved = map[string][]byte{}
	}
	m.saved[name] = b
	return nil
}

func TestAuditCheckpointLocalS3AndWebhook(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "audit.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	au := New(st)
	if err := au.Write(ctx, Event{User: "admin", Action: "site.create", Target: "s1", Result: "success"}); err != nil {
		t.Fatal(err)
	}

	signer := newTestSigner(t)
	s3 := &memCheckpointStorage{}
	mgr := NewCheckpointManager(st, au, signer, func() CheckpointStorage { return s3 })

	// 1. Local checkpoint
	cpLocal, err := mgr.CreateAndPush(ctx, "local", "")
	if err != nil {
		t.Fatalf("local checkpoint: %v", err)
	}
	if cpLocal.Status != "local_only" || cpLocal.ChainHead == "" || cpLocal.KeyVersion != "v1" {
		t.Fatalf("unexpected local checkpoint: %+v", cpLocal)
	}
	if err := mgr.VerifyCheckpoint(*cpLocal); err != nil {
		t.Fatalf("VerifyCheckpoint failed: %v", err)
	}
	// Mutating redundant DB column must fail VerifyCheckpoint cross-check!
	tamperedCP := *cpLocal
	tamperedCP.TotalEntries += 99
	if err := mgr.VerifyCheckpoint(tamperedCP); err == nil {
		t.Fatal("expected VerifyCheckpoint to reject tampered DB column")
	}

	// 2. S3 checkpoint
	cpS3, err := mgr.CreateAndPush(ctx, "s3", "")
	if err != nil {
		t.Fatalf("s3 checkpoint: %v", err)
	}
	if cpS3.Status != "pushed" || len(s3.saved) != 1 {
		t.Fatalf("expected 1 uploaded s3 checkpoint, got %+v saved=%d", cpS3, len(s3.saved))
	}

	// 3. SSRF guard rejects private, 0.0.0.0/8, NAT64, 6to4 & plain http by default
	for _, bad := range []string{
		"https://127.0.0.1/hook",
		"https://0.1.2.3/hook",
		"https://[64:ff9b::127.0.0.1]/hook",
		"https://[2002:7f00:0001::1]/hook",
		"http://example.com/hook",
	} {
		if _, err := mgr.CreateAndPush(ctx, "webhook", bad); err == nil {
			t.Fatalf("expected SSRF rejection for %s", bad)
		}
	}

	// 4. Allowed webhook delivery in test mode
	var received SignedCheckpointEnvelope
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	mgr.allowLocalHTTP = true
	mgr.httpClient = srv.Client()
	cpHook, err := mgr.CreateAndPush(ctx, "webhook", srv.URL)
	if err != nil {
		t.Fatalf("webhook checkpoint: %v", err)
	}
	if cpHook.Status != "pushed" || received.Payload.ChainHead != cpHook.ChainHead || received.SignatureB64 != cpHook.SignatureB64 {
		t.Fatalf("webhook envelope mismatch: cp=%+v recv=%+v", cpHook, received)
	}

	// 5. Corrupted audit chain (attacker drops append-only trigger offline) MUST be refused
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()
	if _, err := rawDB.Exec(`DROP TRIGGER IF EXISTS trg_audit_no_update`); err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.Exec(`UPDATE audit_logs SET target = 'tampered' WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.CreateAndPush(ctx, "local", ""); err == nil {
		t.Fatal("expected checkpoint refusal on corrupted audit chain")
	}
}
