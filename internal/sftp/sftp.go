// Package sftp provides standalone pure-Go SFTP virtual account management and
// a dedicated SFTP daemon (default :2222) backed strictly by fm.FileService
// (os.Root + setuid www-<site> via llstack-priv). It NEVER modifies host sshd
// or creates extra Linux users.
package sftp

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/auth"
	"github.com/web-casa/llstack-panel/internal/store"
)

var (
	reAccount           = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,23}$`)
	dummySFTPArgon2Hash string
)

func init() {
	h, err := auth.HashPassword("llstack-sftp-dummy-timing-normalization-2026")
	if err != nil {
		panic("sftp: failed to initialize dummy Argon2id hash: " + err.Error())
	}
	dummySFTPArgon2Hash = h
}

const (
	sftpMaxAuthFails    = 5
	sftpThrottleWindow  = 15 * time.Minute
	sftpMaxThrottleKeys = 8192
)

// Service manages virtual SFTP accounts (Argon2id password hashes + optional SSH pubkeys)
// and provides authentication callbacks for the standalone pure-Go SFTP server.
type Service struct {
	store     *store.Store
	audit     *audit.Service
	sitesRoot string
	listenPort int

	mu       sync.Mutex
	attempts map[string][]time.Time
}

// NewService constructs a standalone SFTP account service.
func NewService(st *store.Store, au *audit.Service, sitesRoot string) *Service {
	return &Service{
		store:      st,
		audit:      au,
		sitesRoot:  sitesRoot,
		listenPort: 2222,
		attempts:   make(map[string][]time.Time),
	}
}

// SetListenPort records the active SFTP port for UI/API metadata.
func (s *Service) SetListenPort(port int) {
	if port > 0 && port <= 65535 {
		s.listenPort = port
	}
}

// ListenPort returns the configured standalone SFTP port.
func (s *Service) ListenPort() int {
	if s.listenPort <= 0 {
		return 2222
	}
	return s.listenPort
}

// LoginUsername formats the canonical SFTP login identifier for (siteID, accountName).
func LoginUsername(siteID, accountName string) string {
	return siteID + "-" + accountName
}

// CreateAccount creates a virtual SFTP account scoped to siteID's home directory,
// hashes its password with Argon2id (never stored in plaintext), and returns the
// one-time plaintext password to the caller.
func (s *Service) CreateAccount(ctx context.Context, siteID, accountName, password string) (string, error) {
	return s.CreateAccountWithKey(ctx, siteID, accountName, password, "")
}

// CreateAccountWithKey creates a virtual SFTP account with Argon2id password and optional SSH public key.
func (s *Service) CreateAccountWithKey(ctx context.Context, siteID, accountName, password, sshPubKey string) (string, error) {
	if err := s.requireSite(ctx, siteID); err != nil {
		return "", err
	}
	accountName = strings.TrimSpace(accountName)
	if !reAccount.MatchString(accountName) {
		return "", fmt.Errorf("invalid SFTP account name %q (lowercase alphanumeric/._-, 2..24 chars)", accountName)
	}
	if password == "" {
		var err error
		password, err = randPassword(24)
		if err != nil {
			return "", err
		}
	}
	if len(password) < 16 || len(password) > 128 {
		return "", errors.New("SFTP password must be 16..128 characters")
	}
	sshPubKey = strings.TrimSpace(sshPubKey)
	if sshPubKey != "" {
		if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(sshPubKey)); err != nil {
			return "", fmt.Errorf("invalid SSH public key: %w", err)
		}
	}

	loginName := LoginUsername(siteID, accountName)
	if u, _ := s.store.GetSFTPAccountByName(ctx, loginName); u != nil {
		return "", fmt.Errorf("SFTP account already exists: %s", loginName)
	}
	if u, _ := s.store.GetSFTPAccountBySiteAndName(ctx, siteID, accountName); u != nil {
		return "", fmt.Errorf("SFTP account already exists: %s", accountName)
	}

	pwHash, err := auth.HashPassword(password)
	if err != nil {
		return "", fmt.Errorf("hash SFTP password: %w", err)
	}

	jail := path.Join(s.sitesRoot, siteID, "home")
	if _, err := s.store.InsertSFTPAccount(ctx, store.SFTPAccount{
		SiteID:       siteID,
		Username:     loginName,
		JailPath:     jail,
		PasswordHash: pwHash,
		SSHPubKey:    sshPubKey,
		Status:       "active",
	}); err != nil {
		return "", err
	}
	if s.audit != nil {
		_ = s.audit.Write(ctx, audit.Event{
			Action: "sftp.account.create",
			Target: siteID,
			Result: "success",
			Extra:  map[string]any{"account": loginName},
		})
	}
	return password, nil
}

// RemoveAccount removes an SFTP account strictly owned by siteID.
func (s *Service) RemoveAccount(ctx context.Context, siteID, accountName string) error {
	acc, err := s.lookupForSite(ctx, siteID, accountName)
	if err != nil {
		return err
	}
	if acc == nil {
		return fmt.Errorf("SFTP account not found for site %s: %s", siteID, accountName)
	}
	if err := s.store.DeleteSFTPAccount(ctx, acc.ID); err != nil {
		return err
	}
	if s.audit != nil {
		_ = s.audit.Write(ctx, audit.Event{
			Action: "sftp.account.remove",
			Target: siteID,
			Result: "success",
			Extra:  map[string]any{"account": acc.Username},
		})
	}
	return nil
}

// ListAccounts returns all SFTP accounts for siteID.
func (s *Service) ListAccounts(ctx context.Context, siteID string) ([]store.SFTPAccount, error) {
	return s.store.ListSFTPAccountsBySite(ctx, siteID)
}

func (s *Service) lookupForSite(ctx context.Context, siteID, name string) (*store.SFTPAccount, error) {
	if acc, err := s.store.GetSFTPAccountBySiteAndName(ctx, siteID, name); err != nil {
		return nil, err
	} else if acc != nil {
		return acc, nil
	}
	prefixed := LoginUsername(siteID, name)
	if acc, err := s.store.GetSFTPAccountBySiteAndName(ctx, siteID, prefixed); err != nil {
		return nil, err
	} else if acc != nil {
		return acc, nil
	}
	return nil, nil
}

func (s *Service) lookupForAuth(ctx context.Context, loginUser string) (*store.SFTPAccount, error) {
	loginUser = strings.TrimSpace(loginUser)
	if loginUser == "" || len(loginUser) > 64 {
		return nil, nil
	}
	if acc, err := s.store.GetSFTPAccountByName(ctx, loginUser); err != nil {
		return nil, err
	} else if acc != nil {
		return acc, nil
	}
	// Compatibility for legacy rows stored without "<siteID>-" prefix when client logs in as "<siteID>-<acct>".
	// Try every '-' split point so hyphenated site IDs resolve cleanly.
	for i := 1; i < len(loginUser)-1; i++ {
		if loginUser[i] != '-' {
			continue
		}
		siteID := loginUser[:i]
		shortName := loginUser[i+1:]
		if acc, err := s.store.GetSFTPAccountBySiteAndName(ctx, siteID, shortName); err == nil && acc != nil {
			return acc, nil
		}
	}
	return nil, nil
}

func (s *Service) checkThrottle(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	cutoff := time.Now().Add(-sftpThrottleWindow)
	kept := s.attempts[key][:0]
	for _, ts := range s.attempts[key] {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) == 0 {
		delete(s.attempts, key)
	} else {
		s.attempts[key] = kept
	}
	return len(kept) < sftpMaxAuthFails
}

func (s *Service) recordFailure(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if len(s.attempts) >= sftpMaxThrottleKeys {
		cutoff := now.Add(-sftpThrottleWindow)
		for k, list := range s.attempts {
			kept := list[:0]
			for _, ts := range list {
				if ts.After(cutoff) {
					kept = append(kept, ts)
				}
			}
			if len(kept) == 0 {
				delete(s.attempts, k)
			} else {
				s.attempts[k] = kept
			}
		}
		if len(s.attempts) >= sftpMaxThrottleKeys {
			for k := range s.attempts {
				delete(s.attempts, k)
				break
			}
		}
	}
	s.attempts[key] = append(s.attempts[key], now)
}

func (s *Service) resetThrottle(key string) {
	s.mu.Lock()
	delete(s.attempts, key)
	s.mu.Unlock()
}

// AuthenticatePassword verifies a virtual SFTP account using Argon2id + active site checks + throttling.
func (s *Service) AuthenticatePassword(ctx context.Context, remoteIP, loginUser, password string) (*store.SFTPAccount, error) {
	ipKey := "ip|" + remoteIP
	userKey := "user|" + strings.ToLower(strings.TrimSpace(loginUser))
	if !s.checkThrottle(ipKey) || !s.checkThrottle(userKey) {
		return nil, errors.New("too many failed SFTP authentication attempts")
	}

	acc, err := s.lookupForAuth(ctx, loginUser)
	if err != nil {
		return nil, errors.New("authentication error")
	}

	pwOK := false
	if acc != nil && acc.PasswordHash != "" {
		pwOK, _ = auth.VerifyPassword(password, acc.PasswordHash)
	} else if dummySFTPArgon2Hash != "" {
		_, _ = auth.VerifyPassword(password, dummySFTPArgon2Hash)
	}

	if acc == nil || !pwOK || acc.Status != "active" {
		s.recordFailure(ipKey)
		s.recordFailure(userKey)
		if s.audit != nil {
			_ = s.audit.Write(ctx, audit.Event{
				User:   loginUser,
				IP:     remoteIP,
				Action: "sftp.auth",
				Target: loginUser,
				Result: "failed",
			})
		}
		return nil, errors.New("invalid credentials")
	}

	if err := s.requireSite(ctx, acc.SiteID); err != nil {
		s.recordFailure(ipKey)
		return nil, errors.New("site inactive")
	}

	s.resetThrottle(ipKey)
	s.resetThrottle(userKey)
	return acc, nil
}

// RecordAuthSuccess writes a verified sftp.auth success audit event ONLY after SSH handshake completes
// (ensuring publickey probes without proof-of-possession signature are never audited as logins).
func (s *Service) RecordAuthSuccess(ctx context.Context, remoteIP, username, siteID, method string) {
	if s.audit == nil {
		return
	}
	_ = s.audit.Write(ctx, audit.Event{
		User:   username,
		IP:     remoteIP,
		Action: "sftp.auth",
		Target: siteID,
		Result: "success",
		Extra:  map[string]any{"method": method},
	})
}

// AuthenticatePublicKey verifies an SSH public key against an SFTP account's configured authorized key.
func (s *Service) AuthenticatePublicKey(ctx context.Context, remoteIP, loginUser string, key ssh.PublicKey) (*store.SFTPAccount, error) {
	if key == nil {
		return nil, errors.New("missing public key")
	}
	ipKey := "ip|" + remoteIP
	if !s.checkThrottle(ipKey) {
		return nil, errors.New("too many failed SFTP authentication attempts")
	}
	acc, err := s.lookupForAuth(ctx, loginUser)
	if err != nil || acc == nil || acc.Status != "active" || strings.TrimSpace(acc.SSHPubKey) == "" {
		return nil, errors.New("public key not authorized")
	}
	allowed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(acc.SSHPubKey))
	if err != nil {
		return nil, errors.New("public key not authorized")
	}
	if subtle.ConstantTimeCompare(allowed.Marshal(), key.Marshal()) != 1 {
		s.recordFailure(ipKey)
		return nil, errors.New("public key not authorized")
	}
	if err := s.requireSite(ctx, acc.SiteID); err != nil {
		return nil, errors.New("site inactive")
	}
	return acc, nil
}

func (s *Service) requireSite(ctx context.Context, siteID string) error {
	st, err := s.store.GetSite(ctx, siteID)
	if err != nil {
		return err
	}
	if st == nil || st.Status != "active" {
		return fmt.Errorf("site not active: %s", siteID)
	}
	return nil
}
