package terminal

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/priv"
	"github.com/web-casa/llstack-panel/internal/store"
)

type fakeFrame struct {
	ft      byte
	payload []byte
}

type fakeStream struct {
	meta   map[string]any
	outCh  chan fakeFrame
	inBuf  []byte
	resizes []priv.TermResizePayload
	mu     sync.Mutex
	closed bool
}

func newFakeStream() *fakeStream {
	return &fakeStream{
		meta: map[string]any{
			"unit_name":    "llstack-term-test.service",
			"pid":          4242,
			"cgroup_path":  "/llstack-site-site001.slice/llstack-term-test.service",
			"cap_eff":      "0000000000000000",
			"no_new_privs": true,
		},
		outCh: make(chan fakeFrame, 16),
	}
}

func (f *fakeStream) Meta() map[string]any { return f.meta }

func (f *fakeStream) ReadFrame() (byte, []byte, error) {
	fr, ok := <-f.outCh
	if !ok {
		return 0, nil, io.EOF
	}
	return fr.ft, fr.payload, nil
}

func (f *fakeStream) WriteStdin(p []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return io.ErrClosedPipe
	}
	f.inBuf = append(f.inBuf, p...)
	// Echo back with redacted tag to verify full duplex without logging.
	f.outCh <- fakeFrame{ft: priv.TermFrameStdout, payload: append([]byte("ECHO:"), p...)}
	return nil
}

func (f *fakeStream) Resize(cols, rows uint16) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resizes = append(f.resizes, priv.TermResizePayload{Cols: cols, Rows: rows})
	return nil
}

func (f *fakeStream) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.closed {
		f.closed = true
		close(f.outCh)
	}
	return nil
}

type fakeAttacher struct {
	lastStream *fakeStream
}

func (a *fakeAttacher) AttachTerminal(_ context.Context, _ priv.TermAttachArgs) (Stream, error) {
	a.lastStream = newFakeStream()
	return a.lastStream, nil
}

func openTerminalTestEnv(t *testing.T) (*store.Store, *audit.Service, *fakeAttacher, *Service) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "term.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if err := st.Migrate(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.InsertSite(context.Background(), store.Site{
		ID: "site001", Name: "example.test", LinuxUser: "www-site001", HomeDir: "/srv/llstack/sites/site001/home", Status: "active",
	}); err != nil {
		t.Fatalf("insert site: %v", err)
	}
	au := audit.New(st)
	att := &fakeAttacher{}
	svc := NewServiceWithAttacher(st, att, au)
	return st, au, att, svc
}

func TestWebTerminalDefaultOffAndSingleUseTicketAndRedactedAudit(t *testing.T) {
	st, _, att, svc := openTerminalTestEnv(t)
	ctx := context.Background()

	// 1. Default MUST be OFF.
	if enabled, err := svc.IsEnabled(ctx); err != nil || enabled {
		t.Fatalf("expected default disabled, got enabled=%v err=%v", enabled, err)
	}
	if _, err := svc.IssueTicket(ctx, "site001", 1, "admin", "127.0.0.1", 120, 32); !errors.Is(err, ErrFeatureDisabled) {
		t.Fatalf("expected ErrFeatureDisabled by default, got %v", err)
	}

	// 2. Enable opt-in flag.
	privNet := true
	if err := svc.SetConfig(ctx, true, &privNet, "admin", "127.0.0.1"); err != nil {
		t.Fatalf("enable web terminal: %v", err)
	}
	tk, err := svc.IssueTicket(ctx, "site001", 1, "admin", "127.0.0.1", 100, 30)
	if err != nil || tk.Ticket == "" {
		t.Fatalf("issue ticket: %+v err=%v", tk, err)
	}

	// 3. Spin up test WebSocket endpoint and verify end-to-end stream + resize + redacted audit.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := svc.ServeWS(w, r, "site001", r.URL.Query().Get("ticket"), 1); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "?ticket=" + tk.Ticket
	secretInput := "SUPER_SECRET_PASSWORD_12345\n"

	// Cross-origin attempt must be rejected WITHOUT consuming ticket? Wait: origin check runs BEFORE consumeTicket!
	badHeader := http.Header{"Origin": []string{"https://evil.example.com"}}
	if _, resp, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPHeader: badHeader}); err == nil {
		t.Fatal("expected cross-origin websocket to be rejected")
	} else if resp != nil && resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin, got %d", resp.StatusCode)
	}

	// Same-origin connection succeeds.
	goodHeader := http.Header{"Origin": []string{srv.URL}}
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPHeader: goodHeader})
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}

	// Read meta frame first.
	mt, metaBytes, err := conn.Read(ctx)
	if err != nil || mt != websocket.MessageText || !strings.Contains(string(metaBytes), "llstack-site-site001.slice") {
		t.Fatalf("unexpected meta frame: mt=%v body=%q err=%v", mt, string(metaBytes), err)
	}

	// Send resize + secret input.
	resizeMsg, _ := json.Marshal(clientControlMsg{Type: "resize", Cols: 140, Rows: 40})
	if err := conn.Write(ctx, websocket.MessageText, resizeMsg); err != nil {
		t.Fatalf("write resize: %v", err)
	}
	if err := conn.Write(ctx, websocket.MessageBinary, []byte(secretInput)); err != nil {
		t.Fatalf("write stdin: %v", err)
	}

	// Read echoed stdout.
	mt, outBytes, err := conn.Read(ctx)
	if err != nil || mt != websocket.MessageBinary || string(outBytes) != "ECHO:"+secretInput {
		t.Fatalf("unexpected stdout frame: mt=%v body=%q err=%v", mt, string(outBytes), err)
	}

	// Replaying the same ticket MUST fail (single-use).
	if _, resp, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPHeader: goodHeader}); err == nil {
		t.Fatal("expected replayed ticket to be rejected")
	} else if resp != nil && resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for replayed ticket, got %d", resp.StatusCode)
	}

	// Close session cleanly.
	_ = conn.Close(websocket.StatusNormalClosure, "done")
	time.Sleep(50 * time.Millisecond)

	if att.lastStream == nil || len(att.lastStream.resizes) != 1 || att.lastStream.resizes[0].Cols != 140 {
		t.Fatalf("expected resize 140x40 to propagate, got %+v", att.lastStream)
	}

	// Verify session metadata persisted AND zero secret keystrokes leaked into audit logs or sessions!
	sessions, err := svc.ListSessions(ctx, "site001", 10)
	if err != nil || len(sessions) != 1 {
		t.Fatalf("expected 1 recorded session, got %+v err=%v", sessions, err)
	}
	if sessions[0].BytesIn != int64(len(secretInput)) || sessions[0].CgroupPath != "/llstack-site-site001.slice/llstack-term-test.service" {
		t.Fatalf("unexpected session metadata: %+v", sessions[0])
	}
	entries, err := st.ListAuditLogs(ctx, 20)
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	for _, e := range entries {
		if strings.Contains(e.Extra, "SUPER_SECRET_PASSWORD_12345") {
			t.Fatalf("SECURITY FAILURE: keystroke leaked into audit log: %+v", e)
		}
	}

	// Turning feature flag OFF immediately blocks new tickets.
	if err := svc.SetConfig(ctx, false, nil, "admin", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.IssueTicket(ctx, "site001", 1, "admin", "127.0.0.1", 120, 32); !errors.Is(err, ErrFeatureDisabled) {
		t.Fatalf("expected ErrFeatureDisabled after disabling flag, got %v", err)
	}
}
