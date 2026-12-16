package ssl

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	panelcrypto "github.com/web-casa/llstack-panel/internal/crypto"
	"github.com/web-casa/llstack-panel/internal/store"
)

func TestLocalSolverExplicitWorldReadableUnderStrictUmask(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permissions")
	}
	old := syscall.Umask(0o027)
	defer syscall.Umask(old)

	dir := filepath.Join(t.TempDir(), "acme")
	solver, err := NewLocalSolver(dir)
	if err != nil {
		t.Fatalf("NewLocalSolver: %v", err)
	}
	di, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if di.Mode().Perm() != 0o755 {
		t.Fatalf("acme dir perm = %04o, want 0755", di.Mode().Perm())
	}

	if err := solver.Present(context.Background(), "example.test", "tok123", "tok123.thumb"); err != nil {
		t.Fatalf("Present: %v", err)
	}
	fi, err := os.Stat(filepath.Join(dir, "tok123"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o644 {
		t.Fatalf("challenge file perm = %04o, want 0644 (must override daemon UMask=0027)", fi.Mode().Perm())
	}
	if err := solver.Present(context.Background(), "example.test", "../escape", "x"); err == nil {
		t.Fatal("traversal token must be rejected")
	}
	if err := solver.CleanUp(context.Background(), "example.test", "tok123", "tok123.thumb"); err != nil {
		t.Fatalf("CleanUp: %v", err)
	}
}

func TestLetsEncryptClientCustomCABundleVerifiesPrivateHTTPS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"newNonce":"ok"}`))
	}))
	defer srv.Close()

	caPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: srv.Certificate().Raw,
	})
	caPath := filepath.Join(t.TempDir(), "pebble-ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0o644); err != nil {
		t.Fatal(err)
	}

	// Without CA bundle, default client MUST reject self-signed TLS server (no InsecureSkipVerify).
	plainCli := NewLetsEncryptClient("qa@example.test", nil)
	hcPlain, err := plainCli.resolveHTTPClient()
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := hcPlain.Get(srv.URL); err == nil {
		resp.Body.Close()
		t.Fatal("client without CA bundle unexpectedly trusted self-signed TLS server")
	}

	// With CA bundle configured, TLS handshake succeeds cleanly.
	caCli := NewLetsEncryptClient("qa@example.test", nil)
	caCli.CABundlePath = caPath
	hcCA, err := caCli.resolveHTTPClient()
	if err != nil {
		t.Fatalf("resolveHTTPClient with CA bundle: %v", err)
	}
	resp, err := hcCA.Get(srv.URL)
	if err != nil {
		t.Fatalf("GET with custom CA bundle failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
}

func TestServiceRenewSite(t *testing.T) {
	ctx := context.Background()
	svc, _, ac, _, _ := testService(t)

	// Renew before enabling SSL must fail cleanly.
	if err := svc.RenewSite(ctx, "site001"); err == nil {
		t.Fatal("RenewSite before enabling SSL must fail")
	}

	// Enable LE SSL then trigger on-demand RenewSite -> cert rotates cleanly.
	if err := svc.EnableLetsEncrypt(ctx, "site001"); err != nil {
		t.Fatalf("EnableLetsEncrypt: %v", err)
	}
	c2, k2 := selfSigned(t, "example.com", time.Now().Add(90*24*time.Hour))
	ac.renewCert, ac.renewKey = c2, k2
	if err := svc.RenewSite(ctx, "site001"); err != nil {
		t.Fatalf("RenewSite: %v", err)
	}
	gotCert, _, err := svc.certs.Load("example.com")
	if err != nil {
		t.Fatal(err)
	}
	if string(gotCert) != string(c2) {
		t.Fatal("RenewSite did not replace stored certificate with renewed cert")
	}

	// Custom cert must NOT be ACME-renewed.
	cCustom, kCustom := selfSigned(t, "example.com", time.Now().Add(365*24*time.Hour))
	if err := svc.InstallCustom(ctx, "site001", cCustom, kCustom); err != nil {
		t.Fatalf("InstallCustom: %v", err)
	}
	if err := svc.RenewSite(ctx, "site001"); err == nil {
		t.Fatal("RenewSite on custom certificate must fail")
	}
}

func TestStoreAccountKeyStoreFailClosedAndIsolation(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "acme-store.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}

	rawKey, err := panelcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	c1, err := panelcrypto.New(rawKey)
	if err != nil {
		t.Fatal(err)
	}
	rawKey2, err := panelcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	c2, err := panelcrypto.New(rawKey2)
	if err != nil {
		t.Fatal(err)
	}

	// Nil cipher must fail-closed on SaveAccountKey (never write plaintext).
	nilKS := NewStoreAccountKeyStore(st, nil)
	k0, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err := nilKS.SaveAccountKey(ctx, "https://acme-a.test/dir", k0); err == nil {
		t.Fatal("SaveAccountKey with nil cipher must fail closed")
	}

	ks := NewStoreAccountKeyStore(st, c1)
	dirA := "https://ACME-A.test/dir/"
	dirB := "https://acme-b.test/dir"

	// Empty slot returns (nil, nil).
	gotNil, err := ks.LoadAccountKey(ctx, dirA)
	if err != nil || gotNil != nil {
		t.Fatalf("empty LoadAccountKey = (%v, %v), want (nil, nil)", gotNil, err)
	}

	// Save under dirA and verify encrypted at rest (enc2:, zero plaintext PRIVATE KEY).
	kA, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err := ks.SaveAccountKey(ctx, dirA, kA); err != nil {
		t.Fatalf("SaveAccountKey A: %v", err)
	}
	storedA, ok, err := st.GetSetting(ctx, AccountKeySettingKey("https://acme-a.test/dir"))
	if err != nil || !ok {
		t.Fatalf("GetSetting normalized dirA failed: ok=%v err=%v", ok, err)
	}
	if !strings.HasPrefix(storedA, "enc2:") || strings.Contains(storedA, "PRIVATE KEY") {
		t.Fatalf("account key not properly encrypted: %q", storedA)
	}

	// Normalized URL loads exact same key; distinct directory URL is strictly isolated.
	loadedA, err := ks.LoadAccountKey(ctx, "https://acme-a.test/dir")
	if err != nil || loadedA == nil {
		t.Fatalf("LoadAccountKey normalized dirA failed: %v", err)
	}
	derWant, _ := x509.MarshalPKIXPublicKey(kA.Public())
	derGot, _ := x509.MarshalPKIXPublicKey(loadedA.Public())
	if sha256.Sum256(derWant) != sha256.Sum256(derGot) {
		t.Fatal("loaded ACME account public key does not match saved key")
	}
	if isolated, err := ks.LoadAccountKey(ctx, dirB); err != nil || isolated != nil {
		t.Fatalf("distinct dirB leaked key from dirA: (%v, %v)", isolated, err)
	}

	// Wrong master.key MUST fail closed (never silently fall back to generating a new key).
	wrongKS := NewStoreAccountKeyStore(st, c2)
	if _, err := wrongKS.LoadAccountKey(ctx, dirA); err == nil {
		t.Fatal("wrong cipher must fail closed when decrypting ACME account key")
	}

	// Legacy plaintext private key in DB MUST be rejected with ErrPlaintextAccountKey.
	if err := st.SetSetting(ctx, AccountKeySettingKey(dirB), "-----BEGIN PRIVATE KEY-----\nfake\n-----END PRIVATE KEY-----"); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.LoadAccountKey(ctx, dirB); !errors.Is(err, ErrPlaintextAccountKey) {
		t.Fatalf("plaintext key error = %v, want ErrPlaintextAccountKey", err)
	}
}

func TestLetsEncryptClientReusesAccountKeyAndKID(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "acme-reuse.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}
	rk, _ := panelcrypto.GenerateKey()
	cipher, _ := panelcrypto.New(rk)
	ks := NewStoreAccountKeyStore(st, cipher)

	var (
		mu             sync.Mutex
		registeredKeys = map[string]string{} // thumbprint -> account URI
		accountStatus  = "valid"
		createdCount   atomic.Int32
		lookupCount    atomic.Int32
	)

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "qa-nonce-123456")
		switch r.URL.Path {
		case "/dir":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"newNonce":   srv.URL + "/nonce",
				"newAccount": srv.URL + "/new-acct",
				"newOrder":   srv.URL + "/new-order",
			})
		case "/nonce":
			w.WriteHeader(http.StatusOK)
		case "/new-acct":
			var jws struct {
				Protected string `json:"protected"`
				Payload   string `json:"payload"`
			}
			_ = json.NewDecoder(r.Body).Decode(&jws)
			protBytes, _ := base64.RawURLEncoding.DecodeString(jws.Protected)
			payBytes, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
			var prot struct {
				JWK json.RawMessage `json:"jwk"`
			}
			var pay struct {
				OnlyReturnExisting bool `json:"onlyReturnExisting"`
			}
			_ = json.Unmarshal(protBytes, &prot)
			_ = json.Unmarshal(payBytes, &pay)
			fp := string(prot.JWK)

			mu.Lock()
			uri, exists := registeredKeys[fp]
			stVal := accountStatus
			if pay.OnlyReturnExisting {
				lookupCount.Add(1)
				mu.Unlock()
				if !exists {
					w.Header().Set("Content-Type", "application/problem+json")
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"type":"urn:ietf:params:acme:error:accountDoesNotExist","detail":"not found"}`))
					return
				}
				w.Header().Set("Location", uri)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"status":"` + stVal + `"}`))
				return
			}
			if !exists {
				uri = srv.URL + "/acct/1"
				registeredKeys[fp] = uri
				createdCount.Add(1)
			}
			mu.Unlock()
			w.Header().Set("Location", uri)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"status":"` + stVal + `"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cli := NewLetsEncryptClient("ops@example.test", nil)
	cli.DirectoryURL = srv.URL + "/dir"
	cli.AccountStore = ks

	// Concurrent first registration under -race must persist exactly 1 account key & register once.
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ac, err := cli.createRegisteredClient(ctx)
			if err != nil {
				errs <- err
				return
			}
			if string(ac.KID) != srv.URL+"/acct/1" {
				errs <- errors.New("expected cached KID " + srv.URL + "/acct/1, got " + string(ac.KID))
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	// Sequential second call MUST hit onlyReturnExisting 200 without creating a 2nd account.
	ac2, err := cli.createRegisteredClient(ctx)
	if err != nil {
		t.Fatalf("second createRegisteredClient: %v", err)
	}
	if string(ac2.KID) != srv.URL+"/acct/1" {
		t.Fatalf("KID = %q, want %q", ac2.KID, srv.URL+"/acct/1")
	}
	if createdCount.Load() != 1 {
		t.Fatalf("new-account 201 count = %d, want 1", createdCount.Load())
	}
	if lookupCount.Load() < 2 {
		t.Fatalf("onlyReturnExisting lookup count = %d, want >= 2", lookupCount.Load())
	}

	// Deactivated upstream account MUST fail closed without silently creating a new key.
	mu.Lock()
	accountStatus = "deactivated"
	mu.Unlock()
	if _, err := cli.createRegisteredClient(ctx); err == nil || !strings.Contains(err.Error(), "deactivated") {
		t.Fatalf("deactivated account err = %v, want explicit deactivated error", err)
	}

	// Explicit RotateAccountKey replaces the stored ciphertext cleanly.
	before, _, _ := st.GetSetting(ctx, AccountKeySettingKey(cli.DirectoryURL))
	if err := cli.RotateAccountKey(ctx); err != nil {
		t.Fatalf("RotateAccountKey: %v", err)
	}
	after, _, _ := st.GetSetting(ctx, AccountKeySettingKey(cli.DirectoryURL))
	if after == "" || after == before || !strings.HasPrefix(after, "enc2:") {
		t.Fatalf("RotateAccountKey did not replace encrypted account key")
	}
}

func TestSSLServicePreservesWAFGzipAndProxyApps(t *testing.T) {
	ctx := context.Background()
	svc, st, _, vh, _ := testService(t)
	if err := st.UpdateSiteFeatureFlags(ctx, "site001", `{"waf_enabled":true,"enable_gzip":true}`); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertNodeApp(ctx, &store.NodeApp{
		ID: "node01", SiteID: "site001", AppName: "web", AppPath: "/",
		StartupScript: "node server.js", Port: 29010, NodeVersion: "24", EnvVars: "{}", Status: "active",
	}); err != nil {
		t.Fatal(err)
	}
	if err := svc.EnableLetsEncrypt(ctx, "site001"); err != nil {
		t.Fatalf("EnableLetsEncrypt: %v", err)
	}
	if len(vh.applied) == 0 {
		t.Fatal("expected vhost Apply call")
	}
	last := vh.applied[len(vh.applied)-1]
	if !last.WAF || !last.EnableGzip {
		t.Fatalf("SSL install dropped WAF/Gzip flags: WAF=%v Gzip=%v", last.WAF, last.EnableGzip)
	}
	if len(last.ProxyApps) != 1 || last.ProxyApps[0].Port != 29010 {
		t.Fatalf("SSL install dropped Node.js ProxyApps: %+v", last.ProxyApps)
	}
}
