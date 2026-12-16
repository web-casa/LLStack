// Package terminal implements M5-2: an opt-in, default-OFF sandboxed Web Terminal
// backed by coder/websocket, short-lived single-use tickets, origin validation,
// concurrency caps, idle/max-duration timeouts, systemd-run site slice isolation via
// llstack-priv, and strictly redacted metadata-only audit logging (zero keystroke logging).
package terminal

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/priv"
	"github.com/web-casa/llstack-panel/internal/privclient"
	"github.com/web-casa/llstack-panel/internal/store"
)

const (
	// SettingWebTerminalEnabled is the opt-in feature flag gating M5-2 (DEFAULT OFF: "0").
	SettingWebTerminalEnabled = "feature.web_terminal.enabled"
	// SettingWebTerminalPrivateNet controls PrivateNetwork=yes on sandboxed terminal units (DEFAULT ON: "1").
	SettingWebTerminalPrivateNet = "feature.web_terminal.private_network"

	ticketTTL          = 30 * time.Second
	maxSessionsPerSite = 2
	maxSessionsGlobal  = 8
	wsReadLimitBytes   = 32 << 10 // 32 KiB per WS message
	wsIdleTimeout      = 10 * time.Minute
	wsMaxDuration      = 60 * time.Minute
)

var (
	// ErrFeatureDisabled indicates Web Terminal is disabled (default state).
	ErrFeatureDisabled = errors.New("web terminal is disabled by default; administrator must explicitly enable feature.web_terminal.enabled")
	// ErrTooManySessions indicates site or global terminal session concurrency cap was hit.
	ErrTooManySessions = errors.New("maximum concurrent terminal sessions reached")
	// ErrInvalidTicket indicates missing, expired, or already-used single-use WS ticket.
	ErrInvalidTicket = errors.New("invalid or expired terminal ticket")
	// ErrOriginRejected indicates a cross-origin WebSocket upgrade was blocked.
	ErrOriginRejected = errors.New("cross-origin websocket rejected")
	// ErrBackendUnavailable indicates llstack-priv terminal backend is not connected.
	ErrBackendUnavailable = errors.New("terminal backend unavailable")
)

// Stream abstracts a bidirectional PTY stream from llstack-priv for testing.
type Stream interface {
	Meta() map[string]any
	ReadFrame() (byte, []byte, error)
	WriteStdin(p []byte) error
	Resize(cols, rows uint16) error
	Close() error
}

// Attacher opens a sandboxed PTY stream via llstack-priv.
type Attacher interface {
	AttachTerminal(ctx context.Context, args priv.TermAttachArgs) (Stream, error)
}

type privClientAttacher struct {
	c *privclient.Client
}

func (a privClientAttacher) AttachTerminal(ctx context.Context, args priv.TermAttachArgs) (Stream, error) {
	return a.c.AttachTerminal(ctx, args)
}

type wsTicket struct {
	ID         string
	SiteID     string
	UserID     int64
	Username   string
	RemoteIP   string
	Cols       uint16
	Rows       uint16
	ExpiresAt  time.Time
}

type activeSession struct {
	id         string
	siteID     string
	cancel     context.CancelFunc
	stream     Stream
	terminated bool
}

// Service manages opt-in sandboxed Web Terminal sessions.
type Service struct {
	store    *store.Store
	attacher Attacher
	audit    *audit.Service

	mu       sync.Mutex
	tickets  map[string]wsTicket
	sessions map[string]*activeSession
}

// NewService constructs a Web Terminal service wired to llstack-priv.
func NewService(st *store.Store, pc *privclient.Client, au *audit.Service) *Service {
	var att Attacher
	if pc != nil {
		att = privClientAttacher{c: pc}
	}
	return NewServiceWithAttacher(st, att, au)
}

// NewServiceWithAttacher constructs a Web Terminal service with an injectable Attacher (for tests).
func NewServiceWithAttacher(st *store.Store, att Attacher, au *audit.Service) *Service {
	return &Service{
		store:    st,
		attacher: att,
		audit:    au,
		tickets:  make(map[string]wsTicket),
		sessions: make(map[string]*activeSession),
	}
}

// IsEnabled reports whether feature.web_terminal.enabled is explicitly turned ON (default false).
func (s *Service) IsEnabled(ctx context.Context) (bool, error) {
	if s.store == nil {
		return false, nil
	}
	v, ok, err := s.store.GetSetting(ctx, SettingWebTerminalEnabled)
	if err != nil {
		return false, err
	}
	return ok && (v == "1" || strings.EqualFold(v, "true")), nil
}

// IsPrivateNetworkEnabled reports whether PrivateNetwork=yes is enforced on terminal units (default true).
func (s *Service) IsPrivateNetworkEnabled(ctx context.Context) bool {
	if s.store == nil {
		return true
	}
	v, ok, err := s.store.GetSetting(ctx, SettingWebTerminalPrivateNet)
	if err != nil || !ok || v == "" {
		return true
	}
	return v == "1" || strings.EqualFold(v, "true")
}

// SetConfig updates Web Terminal opt-in flags. Disabling immediately terminates all active sessions.
func (s *Service) SetConfig(ctx context.Context, enabled bool, privateNetwork *bool, actor, ip string) error {
	if s.store == nil {
		return errors.New("store unavailable")
	}
	val := "0"
	if enabled {
		val = "1"
	}
	if err := s.store.SetSetting(ctx, SettingWebTerminalEnabled, val); err != nil {
		return err
	}
	if privateNetwork != nil {
		pn := "0"
		if *privateNetwork {
			pn = "1"
		}
		if err := s.store.SetSetting(ctx, SettingWebTerminalPrivateNet, pn); err != nil {
			return err
		}
	}
	terminated := 0
	if !enabled {
		terminated = s.TerminateAll()
	}
	if s.audit != nil {
		_ = s.audit.Write(ctx, audit.Event{
			User:   actor,
			IP:     ip,
			Action: "feature.web_terminal.toggle",
			Target: SettingWebTerminalEnabled,
			Result: "success",
			Extra: map[string]any{
				"enabled":             enabled,
				"terminated_sessions": terminated,
			},
		})
	}
	return nil
}

// ActiveCount returns the number of currently active terminal sessions globally and for a given site.
func (s *Service) ActiveCount(siteID string) (global int, perSite int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	global = len(s.sessions)
	for _, sess := range s.sessions {
		if sess.siteID == siteID {
			perSite++
		}
	}
	return global, perSite
}

// TerminateAll forcefully closes all active/pending terminal sessions and purges unused tickets.
func (s *Service) TerminateAll() int {
	s.mu.Lock()
	clear(s.tickets)
	active := make([]*activeSession, 0, len(s.sessions))
	for _, sess := range s.sessions {
		sess.terminated = true
		active = append(active, sess)
	}
	s.mu.Unlock()
	for _, sess := range active {
		if sess.cancel != nil {
			sess.cancel()
		}
		if sess.stream != nil {
			_ = sess.stream.Close()
		}
	}
	return len(active)
}

// TicketResponse is returned by IssueTicket and used once to upgrade WebSocket.
type TicketResponse struct {
	Ticket     string `json:"ticket"`
	SessionID  string `json:"session_id"`
	ExpiresAt  string `json:"expires_at"`
	IdleSec    int    `json:"idle_timeout_secs"`
	MaxDurSec  int    `json:"max_duration_secs"`
	PrivateNet bool   `json:"private_network"`
}

// IssueTicket mints a short-lived single-use CSPRNG ticket for opening a sandboxed site terminal.
func (s *Service) IssueTicket(ctx context.Context, siteID string, userID int64, username, remoteIP string, cols, rows uint16) (TicketResponse, error) {
	var resp TicketResponse
	enabled, err := s.IsEnabled(ctx)
	if err != nil {
		return resp, err
	}
	if !enabled {
		return resp, ErrFeatureDisabled
	}
	if s.attacher == nil {
		return resp, errors.New("terminal backend unavailable: priv helper not connected")
	}
	if cols == 0 {
		cols = 120
	}
	if rows == 0 {
		rows = 32
	}
	if cols < 20 || cols > 400 || rows < 5 || rows > 120 {
		return resp, errors.New("invalid terminal dimensions (cols 20..400, rows 5..120)")
	}

	now := time.Now()
	s.mu.Lock()
	// Purge expired tickets first.
	for k, tk := range s.tickets {
		if now.After(tk.ExpiresAt) {
			delete(s.tickets, k)
		}
	}
	siteActive := 0
	for _, sess := range s.sessions {
		if sess.siteID == siteID {
			siteActive++
		}
	}
	if len(s.sessions) >= maxSessionsGlobal || siteActive >= maxSessionsPerSite {
		s.mu.Unlock()
		return resp, ErrTooManySessions
	}
	token := randHex(32)
	sessID := randHex(12) // 24 lowercase hex chars
	exp := now.Add(ticketTTL)
	s.tickets[token] = wsTicket{
		ID:        sessID,
		SiteID:    siteID,
		UserID:    userID,
		Username:  username,
		RemoteIP:  remoteIP,
		Cols:      cols,
		Rows:      rows,
		ExpiresAt: exp,
	}
	s.mu.Unlock()

	return TicketResponse{
		Ticket:     token,
		SessionID:  sessID,
		ExpiresAt:  exp.UTC().Format(time.RFC3339),
		IdleSec:    int(wsIdleTimeout.Seconds()),
		MaxDurSec:  int(wsMaxDuration.Seconds()),
		PrivateNet: s.IsPrivateNetworkEnabled(ctx),
	}, nil
}

// consumeAndReserveTicket atomically validates a single-use ticket (bound to siteID and callerUserID)
// and reserves a session slot under s.mu BEFORE WS upgrade and AttachTerminal, preventing concurrent
// cap bypasses and close-switch races.
func (s *Service) consumeAndReserveTicket(siteID, token string, callerUserID int64, cancel context.CancelFunc) (wsTicket, *activeSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tk, ok := s.tickets[token]
	if !ok {
		return wsTicket{}, nil, ErrInvalidTicket
	}
	delete(s.tickets, token) // Strictly single-use even if expired or mismatched.
	if time.Now().After(tk.ExpiresAt) || tk.SiteID != siteID || (callerUserID > 0 && tk.UserID != callerUserID) {
		return wsTicket{}, nil, ErrInvalidTicket
	}
	siteActive := 0
	for _, sess := range s.sessions {
		if sess.siteID == siteID {
			siteActive++
		}
	}
	if len(s.sessions) >= maxSessionsGlobal || siteActive >= maxSessionsPerSite {
		return wsTicket{}, nil, ErrTooManySessions
	}
	slot := &activeSession{
		id:     tk.ID,
		siteID: siteID,
		cancel: cancel,
	}
	s.sessions[tk.ID] = slot
	return tk, slot, nil
}

// clientControlMsg models JSON control messages sent over WebSocket Text frames.
type clientControlMsg struct {
	Type string `json:"type"` // input | resize | ping
	Data string `json:"data,omitempty"`
	Cols uint16 `json:"cols,omitempty"`
	Rows uint16 `json:"rows,omitempty"`
}

// ServeWS upgrades an authenticated, origin-verified WebSocket request bound to a single-use ticket
// and bridges it to a systemd-run sandboxed PTY for siteID.
// Neither keystrokes nor stdout bytes are ever logged.
func (s *Service) ServeWS(w http.ResponseWriter, r *http.Request, siteID, ticketToken string, callerUserID int64) error {
	ctx := r.Context()
	enabled, err := s.IsEnabled(ctx)
	if err != nil {
		return err
	}
	if !enabled {
		return ErrFeatureDisabled
	}
	if s.attacher == nil {
		return ErrBackendUnavailable
	}

	// Enforce explicit same-origin check BEFORE consuming ticket or upgrading WS.
	// Browser cookie-authenticated requests MUST supply a matching Origin header.
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin != "" {
		if !sameOriginHost(origin, r.Host, r.TLS != nil) {
			return ErrOriginRejected
		}
	} else if len(r.Cookies()) > 0 {
		return ErrOriginRejected
	}

	sessCtx, sessCancel := context.WithTimeout(ctx, wsMaxDuration)
	defer sessCancel()

	tk, slot, err := s.consumeAndReserveTicket(siteID, ticketToken, callerUserID, sessCancel)
	if err != nil {
		return err
	}
	defer func() {
		s.mu.Lock()
		delete(s.sessions, tk.ID)
		s.mu.Unlock()
	}()

	// coder/websocket verifies same-origin automatically when OriginPatterns is nil.
	wsConn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		return fmt.Errorf("accept websocket: %w", err)
	}
	defer wsConn.CloseNow()
	wsConn.SetReadLimit(wsReadLimitBytes)

	privNet := s.IsPrivateNetworkEnabled(ctx)
	stream, err := s.attacher.AttachTerminal(sessCtx, priv.TermAttachArgs{
		Site:           siteID,
		SessionID:      tk.ID,
		Cols:           tk.Cols,
		Rows:           tk.Rows,
		PrivateNetwork: &privNet,
	})
	if err != nil {
		_ = wsConn.Close(websocket.StatusInternalError, "failed to launch sandboxed terminal")
		return err
	}
	defer stream.Close()

	// Re-check kill-switch & reservation after slow AttachTerminal to close any disable race.
	s.mu.Lock()
	wasTerminated := slot.terminated
	if !wasTerminated {
		slot.stream = stream
	}
	s.mu.Unlock()
	stillEnabled, _ := s.IsEnabled(context.Background())
	if wasTerminated || !stillEnabled {
		_ = wsConn.Close(websocket.StatusPolicyViolation, "web terminal disabled")
		return ErrFeatureDisabled
	}

	meta := stream.Meta()
	pid := intFromAny(meta["pid"])
	unitName, _ := meta["unit_name"].(string)
	cgroupPath, _ := meta["cgroup_path"].(string)
	capEff, _ := meta["cap_eff"].(string)
	noNewPrivs, _ := meta["no_new_privs"].(bool)

	if s.store != nil {
		_ = s.store.CreateTerminalSession(context.Background(), store.TerminalSession{
			ID:         tk.ID,
			SiteID:     siteID,
			UserID:     tk.UserID,
			Username:   tk.Username,
			RemoteIP:   tk.RemoteIP,
			Status:     "active",
			PID:        pid,
			UnitName:   unitName,
			CgroupPath: cgroupPath,
		})
	}
	if s.audit != nil {
		_ = s.audit.Write(context.Background(), audit.Event{
			User:   tk.Username,
			IP:     tk.RemoteIP,
			Action: "terminal.session.start",
			Target: siteID,
			Result: "success",
			Extra: map[string]any{
				"session_id":      tk.ID,
				"unit_name":       unitName,
				"pid":             pid,
				"cgroup_path":     cgroupPath,
				"cap_eff":         capEff,
				"no_new_privs":    noNewPrivs,
				"private_network": privNet,
				"redacted":        true,
			},
		})
	}

	var wsWriteMu sync.Mutex
	wsWrite := func(mt websocket.MessageType, b []byte) error {
		wsWriteMu.Lock()
		defer wsWriteMu.Unlock()
		wCtx, wCancel := context.WithTimeout(sessCtx, 30*time.Second)
		defer wCancel()
		return wsConn.Write(wCtx, mt, b)
	}

	// Send verified sandbox metadata header frame to UI so user sees exact isolation details.
	metaMsg, _ := json.Marshal(map[string]any{
		"type":            "meta",
		"session_id":      tk.ID,
		"unit_name":       unitName,
		"pid":             pid,
		"cgroup_path":     cgroupPath,
		"cap_eff":         capEff,
		"no_new_privs":    noNewPrivs,
		"private_network": privNet,
	})
	_ = wsWrite(websocket.MessageText, metaMsg)

	startedAt := time.Now()
	var bytesIn atomic.Int64
	var bytesOut atomic.Int64
	var exitCodeVal atomic.Int64
	exitCodeVal.Store(-999)
	var lastAct atomic.Int64
	lastAct.Store(time.Now().UnixNano())

	// Idle timer guard on the WS side as well.
	done := make(chan struct{})
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-sessCtx.Done():
				_ = stream.Close()
				return
			case <-t.C:
				if time.Since(time.Unix(0, lastAct.Load())) >= wsIdleTimeout {
					sessCancel()
					_ = stream.Close()
					return
				}
			}
		}
	}()

	var wg sync.WaitGroup
	// Stream PTY stdout -> WebSocket
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			ft, payload, rErr := stream.ReadFrame()
			if rErr != nil {
				sessCancel()
				return
			}
			lastAct.Store(time.Now().UnixNano())
			switch ft {
			case priv.TermFrameStdout:
				bytesOut.Add(int64(len(payload)))
				if wErr := wsWrite(websocket.MessageBinary, payload); wErr != nil {
					sessCancel()
					return
				}
			case priv.TermFrameExit:
				var ex priv.TermExitPayload
				if json.Unmarshal(payload, &ex) == nil {
					exitCodeVal.Store(int64(ex.ExitCode))
				}
				exitMsg, _ := json.Marshal(map[string]any{"type": "exit", "payload": json.RawMessage(payload)})
				_ = wsWrite(websocket.MessageText, exitMsg)
				_ = wsConn.Close(websocket.StatusNormalClosure, "terminal exited")
				sessCancel()
				return
			}
		}
	}()

	// Stream WebSocket -> PTY stdin / resize (NEVER log input bytes!)
	for {
		msgType, data, rErr := wsConn.Read(sessCtx)
		if rErr != nil {
			break
		}
		lastAct.Store(time.Now().UnixNano())
		switch msgType {
		case websocket.MessageBinary:
			if len(data) > 0 {
				bytesIn.Add(int64(len(data)))
				if wErr := stream.WriteStdin(data); wErr != nil {
					sessCancel()
				}
			}
		case websocket.MessageText:
			var ctrl clientControlMsg
			if json.Unmarshal(data, &ctrl) == nil {
				switch ctrl.Type {
				case "input":
					if len(ctrl.Data) > 0 {
						raw := []byte(ctrl.Data)
						bytesIn.Add(int64(len(raw)))
						if wErr := stream.WriteStdin(raw); wErr != nil {
							sessCancel()
						}
					}
				case "resize":
					if ctrl.Cols >= 20 && ctrl.Cols <= 400 && ctrl.Rows >= 5 && ctrl.Rows <= 120 {
						_ = stream.Resize(ctrl.Cols, ctrl.Rows)
					}
				case "ping":
					_ = wsWrite(websocket.MessageText, []byte(`{"type":"pong"}`))
				}
			}
		}
	}

	close(done)
	sessCancel()
	_ = stream.Close()
	wg.Wait()

	var exitPtr *int
	finalStatus := "closed"
	if ec := exitCodeVal.Load(); ec != -999 {
		v := int(ec)
		exitPtr = &v
	} else {
		finalStatus = "terminated"
	}

	if s.store != nil {
		_ = s.store.CloseTerminalSession(context.Background(), tk.ID, finalStatus, exitPtr, bytesIn.Load(), bytesOut.Load())
	}
	if s.audit != nil {
		_ = s.audit.Write(context.Background(), audit.Event{
			User:   tk.Username,
			IP:     tk.RemoteIP,
			Action: "terminal.session.end",
			Target: siteID,
			Result: finalStatus,
			Extra: map[string]any{
				"session_id":  tk.ID,
				"unit_name":   unitName,
				"pid":         pid,
				"exit_code":   exitPtr,
				"bytes_in":    bytesIn.Load(),
				"bytes_out":   bytesOut.Load(),
				"duration_ms": time.Since(startedAt).Milliseconds(),
				"redacted":    true,
			},
		})
	}
	return nil
}

// ListSessions returns redacted session metadata history from SQLite.
func (s *Service) ListSessions(ctx context.Context, siteID string, limit int) ([]store.TerminalSession, error) {
	if s.store == nil {
		return nil, nil
	}
	return s.store.ListTerminalSessions(ctx, siteID, limit)
}

func randHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(b)
}

func normalizeHostPort(hostport, scheme string) (string, string, bool) {
	hp := strings.TrimSpace(hostport)
	if hp == "" {
		return "", "", false
	}
	h, p, err := net.SplitHostPort(hp)
	if err != nil {
		// No explicit port; strip IPv6 brackets if present.
		h = strings.TrimPrefix(strings.TrimSuffix(hp, "]"), "[")
		if scheme == "https" {
			p = "443"
		} else {
			p = "80"
		}
	}
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	return h, p, h != ""
}

func sameOriginHost(origin, reqHost string, isTLS bool) bool {
	u, err := url.Parse(strings.TrimSpace(origin))
	if err != nil || u.Host == "" || u.User != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	if isTLS && scheme != "https" {
		return false
	}
	oh, op, ok1 := normalizeHostPort(u.Host, scheme)
	reqScheme := scheme
	if isTLS {
		reqScheme = "https"
	}
	rh, rp, ok2 := normalizeHostPort(reqHost, reqScheme)
	return ok1 && ok2 && oh == rh && op == rp
}

func intFromAny(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case int64:
		return int(n)
	default:
		return 0
	}
}
