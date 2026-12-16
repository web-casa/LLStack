package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/web-casa/llstack-panel/internal/store"
)

// Oturum süreleri (ARCHITECTURE §9.1).
const (
	sessionTTL       = 12 * time.Hour
	sessionCleanupAt = 100 // her N oturum açmada bir temizlik
)

// SessionStore, server-side session yönetimi (SQLite sessions tablosu).
type SessionStore struct {
	st        *store.Store
	creations atomic.Int64
}

// NewSessionStore, SessionStore oluşturur.
func NewSessionStore(st *store.Store) *SessionStore { return &SessionStore{st: st} }

// Create, yeni oturum kurar: (sessionID, csrfToken).
func (s *SessionStore) Create(ctx context.Context, userID int64, ip, userAgent string) (string, string, error) {
	id, err := RandHex(32)
	if err != nil {
		return "", "", fmt.Errorf("generate session id: %w", err)
	}
	csrf, err := RandHex(32)
	if err != nil {
		return "", "", fmt.Errorf("generate csrf token: %w", err)
	}
	if err := s.st.InsertSession(ctx, store.Session{
		ID: id, UserID: userID, IP: ip, UserAgent: userAgent,
		CSRFToken: csrf,
		ExpiresAt: time.Now().UTC().Add(sessionTTL).Format(time.RFC3339),
	}); err != nil {
		return "", "", err
	}
	// Tembel temizlik.
	if s.creations.Add(1)%sessionCleanupAt == 0 {
		s.st.DeleteExpiredSessions(ctx, time.Now().UTC().Format(time.RFC3339))
	}
	return id, csrf, nil
}

// Validate, oturumu doğrular ve kullanıcıyı döndürür.
func (s *SessionStore) Validate(ctx context.Context, sessionID string) (*store.User, error) {
	if sessionID == "" {
		return nil, errors.New("missing session")
	}
	se, err := s.st.GetSession(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	if se == nil {
		return nil, errors.New("invalid session")
	}
	exp, parseErr := time.Parse(time.RFC3339, se.ExpiresAt)
	if parseErr != nil || !exp.After(time.Now().UTC()) {
		s.st.DeleteSession(ctx, sessionID)
		return nil, errors.New("session expired")
	}
	u, err := s.st.GetUserByID(ctx, se.UserID)
	if err != nil {
		return nil, err
	}
	if u == nil || u.Status != "active" {
		return nil, errors.New("user account disabled")
	}
	return u, nil
}

// Destroy, oturumu kapatır.
func (s *SessionStore) Destroy(ctx context.Context, sessionID string) error {
	return s.st.DeleteSession(ctx, sessionID)
}

// CSRFToken, oturumun CSRF token'ını döndürür.
func (s *SessionStore) CSRFToken(ctx context.Context, sessionID string) (string, error) {
	se, err := s.st.GetSession(ctx, sessionID)
	if err != nil || se == nil {
		return "", errors.New("oturum geçersiz")
	}
	return se.CSRFToken, nil
}

// RandHex generates n cryptographically secure random bytes as lowercase hex.
// Fails closed if the OS CSPRNG returns an error (never falls back to timestamps).
func RandHex(n int) (string, error) {
	if n <= 0 {
		return "", errors.New("invalid random byte length")
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("crypto/rand failed: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// NewRequestID generates a 16-byte random hex identifier (panics only if OS CSPRNG fails).
func NewRequestID() string {
	s, err := RandHex(16)
	if err != nil {
		panic("llstack: crypto/rand unavailable: " + err.Error())
	}
	return s
}
