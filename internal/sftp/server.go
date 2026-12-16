package sftp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	pkgsftp "github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/web-casa/llstack-panel/internal/fm"
)

const (
	sftpMaxConcurrentConns   = 64
	sftpMaxSessionsPerConn   = 8
	sftpMaxActiveUploads     = 32
	sftpMaxActiveUploadBytes = 4 << 30 // 4 GiB global staged temp budget across all SFTP uploads
	sftpHandshakeTimeout     = 10 * time.Second
	sftpIdleTimeout          = 30 * time.Minute
	sftpMaxUploadBytes       = 2 << 30 // 2 GiB safety cap per SFTP file transfer
)

// Server is the standalone pure-Go SFTP daemon (never modifies host sshd).
// Every filesystem operation runs through fm.FileService (PrivBackend -> llstack-priv os.Root + setuid www-<site>).
type Server struct {
	addr        string
	hostKeyPath string
	svc         *Service
	files       *fm.FileService
	log         *slog.Logger

	mu                sync.Mutex
	ln                net.Listener
	closed            bool
	wg                sync.WaitGroup
	sem               chan struct{}
	sshCfg            *ssh.ServerConfig
	activeUploads     atomic.Int32
	activeUploadBytes atomic.Int64
}

// NewServer constructs a standalone pure-Go SFTP server backed by svc and files.
func NewServer(addr, hostKeyPath string, svc *Service, files *fm.FileService, log *slog.Logger) (*Server, error) {
	if strings.TrimSpace(addr) == "" {
		addr = "0.0.0.0:2222"
	}
	if svc == nil || files == nil {
		return nil, errors.New("sftp server requires non-nil service and file service")
	}
	signer, err := loadOrCreateEd25519HostKey(hostKeyPath)
	if err != nil {
		return nil, fmt.Errorf("sftp host key: %w", err)
	}

	s := &Server{
		addr:        addr,
		hostKeyPath: hostKeyPath,
		svc:         svc,
		files:       files,
		log:         log,
		sem:         make(chan struct{}, sftpMaxConcurrentConns),
	}

	if _, portStr, err := net.SplitHostPort(addr); err == nil {
		if p, pErr := strconv.Atoi(portStr); pErr == nil {
			svc.SetListenPort(p)
		}
	}

	cfg := &ssh.ServerConfig{
		MaxAuthTries:  5,
		ServerVersion: "SSH-2.0-LLStack-SFTP",
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			acc, err := svc.AuthenticatePassword(ctx, remoteHost(c.RemoteAddr()), c.User(), string(pass))
			if err != nil {
				return nil, err
			}
			return &ssh.Permissions{
				Extensions: map[string]string{
					"site_id":     acc.SiteID,
					"sftp_user":   acc.Username,
					"auth_method": "password",
				},
			}, nil
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			acc, err := svc.AuthenticatePublicKey(ctx, remoteHost(c.RemoteAddr()), c.User(), key)
			if err != nil {
				return nil, err
			}
			return &ssh.Permissions{
				Extensions: map[string]string{
					"site_id":     acc.SiteID,
					"sftp_user":   acc.Username,
					"auth_method": "publickey",
				},
			}, nil
		},
	}
	cfg.AddHostKey(signer)
	s.sshCfg = cfg
	return s, nil
}

func remoteHost(addr net.Addr) string {
	if addr == nil {
		return "unknown"
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err == nil {
		return host
	}
	return addr.String()
}

// loadOrCreateEd25519HostKey loads or atomically generates a dedicated 0600 Ed25519 SSH host key.
func loadOrCreateEd25519HostKey(keyPath string) (ssh.Signer, error) {
	if strings.TrimSpace(keyPath) == "" {
		return nil, errors.New("host key path is empty")
	}
	if fi, err := os.Lstat(keyPath); err == nil {
		if !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("sftp host key %s must be a regular file", keyPath)
		}
		if fi.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("sftp host key %s has insecure permissions %04o (must be 0600)", keyPath, fi.Mode().Perm())
		}
		raw, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, err
		}
		return ssh.ParsePrivateKey(raw)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	dir := filepath.Dir(keyPath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	block, err := ssh.MarshalPrivateKey(priv, "LLStack Standalone SFTP Host Key")
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(block)

	tmp, err := os.CreateTemp(dir, ".sftp-hostkey-*")
	if err != nil {
		return nil, err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if _, err := tmp.Write(pemBytes); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	if err := os.Rename(tmpPath, keyPath); err != nil {
		return nil, err
	}
	cleanup = false
	return ssh.ParsePrivateKey(pemBytes)
}

// Start begins listening on the configured TCP address and accepts connections asynchronously.
func (s *Server) Start() (string, error) {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()

	if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok && tcpAddr.Port > 0 {
		s.svc.SetListenPort(tcpAddr.Port)
	}

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.acceptLoop(ln)
	}()
	return ln.Addr().String(), nil
}

// Close gracefully stops accepting new connections and waits briefly for active handlers.
func (s *Server) Close() error {
	s.mu.Lock()
	s.closed = true
	ln := s.ln
	s.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
	}
	return nil
}

func (s *Server) acceptLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return
			}
			if s.log != nil {
				s.log.Warn("sftp accept error", "error", err)
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}
		select {
		case s.sem <- struct{}{}:
			s.wg.Add(1)
			go func(c net.Conn) {
				defer s.wg.Done()
				defer func() { <-s.sem }()
				defer func() {
					if rec := recover(); rec != nil && s.log != nil {
						s.log.Error("sftp conn panic recovered", "panic", fmt.Sprint(rec), "stack", string(debug.Stack()))
					}
				}()
				s.handleConn(c)
			}(conn)
		default:
			_ = conn.Close()
		}
	}
}

func (s *Server) handleConn(rawConn net.Conn) {
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(sftpHandshakeTimeout))

	sshConn, chans, reqs, err := ssh.NewServerConn(rawConn, s.sshCfg)
	if err != nil {
		return
	}
	defer sshConn.Close()

	// Clear handshake deadline and enforce idle deadline via keepalive/activity tracking.
	_ = rawConn.SetDeadline(time.Now().Add(sftpIdleTimeout))

	siteID := ""
	sftpUser := ""
	authMethod := "unknown"
	if sshConn.Permissions != nil {
		siteID = sshConn.Permissions.Extensions["site_id"]
		sftpUser = sshConn.Permissions.Extensions["sftp_user"]
		if m := sshConn.Permissions.Extensions["auth_method"]; m != "" {
			authMethod = m
		}
	}
	if siteID == "" {
		return
	}

	// Audit successful SFTP authentication strictly AFTER SSH handshake & proof-of-possession succeed.
	auditCtx, auditCancel := context.WithTimeout(context.Background(), 5*time.Second)
	s.svc.RecordAuthSuccess(auditCtx, remoteHost(rawConn.RemoteAddr()), sftpUser, siteID, authMethod)
	auditCancel()

	// Reject ALL global SSH requests (blocks tcpip-forward / remote port forwarding completely).
	go ssh.DiscardRequests(reqs)

	sessSem := make(chan struct{}, sftpMaxSessionsPerConn)
	for newChan := range chans {
		// Reject all non-session channels (blocks direct-tcpip / local port forwarding completely).
		if newChan.ChannelType() != "session" {
			_ = newChan.Reject(ssh.Prohibited, "only SFTP subsystem sessions are permitted")
			continue
		}
		select {
		case sessSem <- struct{}{}:
		default:
			_ = newChan.Reject(ssh.ResourceShortage, "too many concurrent SFTP sessions on this connection")
			continue
		}
		channel, requests, err := newChan.Accept()
		if err != nil {
			<-sessSem
			continue
		}
		go func(ch ssh.Channel, reqs <-chan *ssh.Request) {
			defer func() { <-sessSem }()
			s.handleSession(rawConn, siteID, ch, reqs)
		}(channel, requests)
	}
}

func (s *Server) handleSession(rawConn net.Conn, siteID string, channel ssh.Channel, requests <-chan *ssh.Request) {
	defer channel.Close()
	defer func() {
		if rec := recover(); rec != nil && s.log != nil {
			s.log.Error("sftp session panic recovered", "site", siteID, "panic", fmt.Sprint(rec), "stack", string(debug.Stack()))
		}
	}()

	sftpStarted := false
	for req := range requests {
		if req.Type == "subsystem" && len(req.Payload) >= 4 {
			nameLen := int(req.Payload[0])<<24 | int(req.Payload[1])<<16 | int(req.Payload[2])<<8 | int(req.Payload[3])
			if nameLen == len(req.Payload)-4 && string(req.Payload[4:]) == "sftp" && !sftpStarted {
				sftpStarted = true
				_ = req.Reply(true, nil)

				fs := &siteSFTPFS{
					siteID:  siteID,
					files:   s.files,
					rawConn: rawConn,
					srv:     s,
				}
				handlers := pkgsftp.Handlers{
					FileGet:  fs,
					FilePut:  fs,
					FileCmd:  fs,
					FileList: fs,
				}
				srv := pkgsftp.NewRequestServer(channel, handlers)
				if err := srv.Serve(); err != nil && !errors.Is(err, io.EOF) && s.log != nil {
					s.log.Debug("sftp session ended", "site", siteID, "error", err)
				}
				_ = srv.Close()
				return
			}
		}
		// Reject shell, exec, pty-req, env, x11-req, and all non-SFTP requests unconditionally.
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
	}
}

// ---------------- Virtual SFTP Filesystem backed by fm.FileService (os.Root + setuid) ----------------

type siteSFTPFS struct {
	siteID  string
	files   *fm.FileService
	rawConn net.Conn
	srv     *Server
}

func (f *siteSFTPFS) reserveUploadSlot() bool {
	if f.srv == nil {
		return true
	}
	if f.srv.activeUploads.Add(1) > sftpMaxActiveUploads {
		f.srv.activeUploads.Add(-1)
		return false
	}
	return true
}

func (f *siteSFTPFS) releaseUploadSlot() {
	if f.srv != nil {
		f.srv.activeUploads.Add(-1)
	}
}

func (f *siteSFTPFS) reserveUploadBytes(delta int64) bool {
	if delta <= 0 || f.srv == nil {
		return true
	}
	if f.srv.activeUploadBytes.Add(delta) > sftpMaxActiveUploadBytes {
		f.srv.activeUploadBytes.Add(-delta)
		return false
	}
	return true
}

func (f *siteSFTPFS) releaseUploadBytes(n int64) {
	if n > 0 && f.srv != nil {
		f.srv.activeUploadBytes.Add(-n)
	}
}

func (f *siteSFTPFS) touch() {
	if f.rawConn != nil {
		_ = f.rawConn.SetDeadline(time.Now().Add(sftpIdleTimeout))
	}
}

// cleanVirtualRel maps any SFTP path ("/", "/dir/file", "../../etc/passwd") into a
// strictly site-home-relative POSIX path ("." or "dir/file").
func cleanVirtualRel(p string) string {
	cleaned := path.Clean("/" + strings.ReplaceAll(p, "\\", "/"))
	rel := strings.TrimPrefix(cleaned, "/")
	if rel == "" {
		return "."
	}
	return rel
}

func mapSFTPErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return pkgsftp.ErrSSHFxNoSuchFile
	}
	if errors.Is(err, os.ErrPermission) {
		return pkgsftp.ErrSSHFxPermissionDenied
	}
	return pkgsftp.ErrSSHFxFailure
}

// Fileread returns a random-access jailed reader (handles pipelined out-of-order SFTP reads cleanly).
func (f *siteSFTPFS) Fileread(r *pkgsftp.Request) (io.ReaderAt, error) {
	f.touch()
	rel := cleanVirtualRel(r.Filepath)
	if rel == "." {
		return nil, pkgsftp.ErrSSHFxPermissionDenied
	}
	ctx := r.Context()
	fi, err := f.files.StatInfo(ctx, f.siteID, rel)
	if err != nil {
		return nil, mapSFTPErr(err)
	}
	if fi.IsDir() {
		return nil, pkgsftp.ErrSSHFxPermissionDenied
	}
	return &sftpReadHandle{
		fs:   f,
		rel:  rel,
		size: fi.Size(),
	}, nil
}

// Filewrite opens a staged write handle that commits through the site's jailed FileService on clean Close.
func (f *siteSFTPFS) Filewrite(r *pkgsftp.Request) (io.WriterAt, error) {
	f.touch()
	rel := cleanVirtualRel(r.Filepath)
	if rel == "." {
		return nil, pkgsftp.ErrSSHFxPermissionDenied
	}
	flags := r.Pflags()
	ctx := r.Context()

	fi, statErr := f.files.StatInfo(ctx, f.siteID, rel)
	exists := false
	if statErr == nil {
		exists = true
		if fi.IsDir() {
			return nil, pkgsftp.ErrSSHFxPermissionDenied
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return nil, mapSFTPErr(statErr)
	}

	if flags.Creat && flags.Excl && exists {
		return nil, pkgsftp.ErrSSHFxFailure
	}
	if !flags.Creat && !exists {
		return nil, pkgsftp.ErrSSHFxNoSuchFile
	}

	if !f.reserveUploadSlot() {
		return nil, pkgsftp.ErrSSHFxFailure
	}
	tmp, err := os.CreateTemp("", ".llstack-sftp-up-*")
	if err != nil {
		f.releaseUploadSlot()
		return nil, pkgsftp.ErrSSHFxFailure
	}
	_ = tmp.Chmod(0o600)

	var seeded int64
	// Preserve existing content on any non-truncating open of an existing file (CREAT without TRUNC, APPEND, or in-place write).
	if exists && !flags.Trunc {
		rc, openErr := f.files.OpenReadStream(ctx, f.siteID, rel)
		if openErr != nil {
			tmpPath := tmp.Name()
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
			f.releaseUploadSlot()
			return nil, mapSFTPErr(openErr)
		}
		n, copyErr := io.Copy(tmp, io.LimitReader(rc, sftpMaxUploadBytes+1))
		_ = rc.Close()
		if copyErr != nil || n > sftpMaxUploadBytes || !f.reserveUploadBytes(n) {
			tmpPath := tmp.Name()
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
			f.releaseUploadSlot()
			return nil, pkgsftp.ErrSSHFxFailure
		}
		seeded = n
	}
	return &sftpWriteHandle{
		fs:          f,
		rel:         rel,
		tmp:         tmp,
		append:      flags.Append,
		maxOffset:   seeded,
		reservedLen: seeded,
	}, nil
}

// Filecmd handles Mkdir, Remove, Rmdir, Rename, Setstat — strictly non-recursive for Remove/Rmdir and no Symlink/Link.
func (f *siteSFTPFS) Filecmd(r *pkgsftp.Request) error {
	f.touch()
	ctx := r.Context()
	rel := cleanVirtualRel(r.Filepath)
	switch r.Method {
	case "Setstat":
		// Verify path exists inside site jail; ownership/modes are governed by site UID/umask.
		if _, err := f.files.StatInfo(ctx, f.siteID, rel); err != nil {
			return mapSFTPErr(err)
		}
		return nil
	case "Rename":
		if rel == "." {
			return pkgsftp.ErrSSHFxPermissionDenied
		}
		targetRel := cleanVirtualRel(r.Target)
		if targetRel == "." {
			return pkgsftp.ErrSSHFxPermissionDenied
		}
		return mapSFTPErr(f.files.Rename(ctx, f.siteID, rel, targetRel))
	case "Remove":
		if rel == "." {
			return pkgsftp.ErrSSHFxPermissionDenied
		}
		return mapSFTPErr(f.files.UnlinkFile(ctx, f.siteID, rel))
	case "Rmdir":
		if rel == "." {
			return pkgsftp.ErrSSHFxPermissionDenied
		}
		return mapSFTPErr(f.files.RemoveEmptyDir(ctx, f.siteID, rel))
	case "Mkdir":
		if rel == "." {
			return nil
		}
		return mapSFTPErr(f.files.Mkdir(ctx, f.siteID, rel))
	case "Symlink", "Link":
		// Symlink creation is unconditionally prohibited to protect site os.Root invariants.
		return pkgsftp.ErrSSHFxOpUnsupported
	default:
		return pkgsftp.ErrSSHFxOpUnsupported
	}
}

// Filelist handles List, Stat, and Lstat inside the site jail.
func (f *siteSFTPFS) Filelist(r *pkgsftp.Request) (pkgsftp.ListerAt, error) {
	f.touch()
	ctx := r.Context()
	rel := cleanVirtualRel(r.Filepath)
	switch r.Method {
	case "List":
		entries, err := f.files.ListInfo(ctx, f.siteID, rel)
		if err != nil {
			return nil, mapSFTPErr(err)
		}
		return listerAt(entries), nil
	case "Stat", "Lstat":
		info, err := f.files.StatInfo(ctx, f.siteID, rel)
		if err != nil {
			return nil, mapSFTPErr(err)
		}
		return listerAt([]os.FileInfo{info}), nil
	case "Readlink":
		return nil, pkgsftp.ErrSSHFxOpUnsupported
	default:
		return nil, pkgsftp.ErrSSHFxOpUnsupported
	}
}

type listerAt []os.FileInfo

func (l listerAt) ListAt(ls []os.FileInfo, offset int64) (int, error) {
	if offset < 0 || offset >= int64(len(l)) {
		return 0, io.EOF
	}
	n := copy(ls, l[offset:])
	if n < len(ls) {
		return n, io.EOF
	}
	return n, nil
}

const sftpReadCacheWindow = 4 << 20 // 4 MiB sliding cache per open read handle

// sftpReadHandle is a genuinely offset-capable jailed reader with a 4 MiB sliding window cache,
// supporting pipelined out-of-order reads and resumed downloads cleanly without spilling temp files.
type sftpReadHandle struct {
	mu       sync.Mutex
	fs       *siteSFTPFS
	rel      string
	size     int64
	winStart int64
	winData  []byte
	closed   bool
}

func (h *sftpReadHandle) ReadAt(p []byte, off int64) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return 0, io.EOF
	}
	h.fs.touch()
	if off < 0 {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	// Serve directly from cached window when possible.
	if len(h.winData) > 0 && off >= h.winStart && off < h.winStart+int64(len(h.winData)) {
		n := copy(p, h.winData[off-h.winStart:])
		if n < len(p) && off+int64(n) >= h.size {
			return n, io.EOF
		}
		if n == len(p) {
			return n, nil
		}
		// Partial hit at window edge: fill the remainder by fetching a fresh window at off+n.
		rem, err := h.fetchWindow(off + int64(n))
		if err != nil {
			return n, err
		}
		if len(rem) == 0 {
			return n, io.EOF
		}
		n2 := copy(p[n:], rem)
		if n+n2 < len(p) {
			return n + n2, io.EOF
		}
		return n + n2, nil
	}
	data, err := h.fetchWindow(off)
	if err != nil {
		return 0, err
	}
	if len(data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, data)
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (h *sftpReadHandle) fetchWindow(off int64) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	data, err := h.fs.files.ReadRange(ctx, h.fs.siteID, h.rel, off, sftpReadCacheWindow)
	if err != nil {
		return nil, mapSFTPErr(err)
	}
	h.winStart = off
	h.winData = data
	return data, nil
}

func (h *sftpReadHandle) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed = true
	h.winData = nil
	return nil
}

// sftpWriteHandle stages writes into a 0600 temp file and atomically commits them
// through fm.FileService (PrivBackend -> llstack-priv os.Root + setuid www-<site>) ONLY on clean Close.
// Implements pkgsftp.TransferError so mid-transfer disconnects discard the temp file without overwriting live state.
type sftpWriteHandle struct {
	mu          sync.Mutex
	fs          *siteSFTPFS
	rel         string
	tmp         *os.File
	append      bool
	aborted     bool
	closed      bool
	maxOffset   int64
	reservedLen int64
}

// TransferError is invoked by github.com/pkg/sftp when a transfer is interrupted or fails before clean close.
func (w *sftpWriteHandle) TransferError(err error) {
	if err == nil {
		return
	}
	w.mu.Lock()
	w.aborted = true
	w.mu.Unlock()
}

func (w *sftpWriteHandle) WriteAt(p []byte, off int64) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.aborted || w.tmp == nil {
		return 0, errors.New("write handle closed or aborted")
	}
	w.fs.touch()
	if off < 0 {
		return 0, pkgsftp.ErrSSHFxFailure
	}
	if w.append {
		if endOff, err := w.tmp.Seek(0, io.SeekEnd); err == nil {
			off = endOff
		}
	}
	endPos := off + int64(len(p))
	if endPos > sftpMaxUploadBytes {
		w.aborted = true
		return 0, pkgsftp.ErrSSHFxFailure
	}
	if endPos > w.maxOffset {
		delta := endPos - w.maxOffset
		if !w.fs.reserveUploadBytes(delta) {
			w.aborted = true
			return 0, pkgsftp.ErrSSHFxFailure
		}
		w.maxOffset = endPos
		w.reservedLen += delta
	}
	n, err := w.tmp.WriteAt(p, off)
	if err != nil {
		w.aborted = true
	}
	return n, err
}

func (w *sftpWriteHandle) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.tmp == nil {
		return nil
	}
	w.closed = true
	aborted := w.aborted
	tmpPath := w.tmp.Name()
	reserved := w.reservedLen
	w.reservedLen = 0
	defer func() {
		_ = w.tmp.Close()
		_ = os.Remove(tmpPath)
		w.tmp = nil
		w.fs.releaseUploadBytes(reserved)
		w.fs.releaseUploadSlot()
	}()

	if aborted {
		return nil
	}

	if _, err := w.tmp.Seek(0, io.SeekStart); err != nil {
		return mapSFTPErr(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	dst, err := w.fs.files.CreateWriteStream(ctx, w.fs.siteID, w.rel, 0o644)
	if err != nil {
		return mapSFTPErr(err)
	}
	if _, err := io.Copy(dst, w.tmp); err != nil {
		_ = dst.Close()
		return mapSFTPErr(err)
	}
	if err := dst.Close(); err != nil {
		return mapSFTPErr(err)
	}
	return nil
}
