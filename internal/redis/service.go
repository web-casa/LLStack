// Package redis manages per-site isolated Valkey/Redis cache instances.
// Each enabled site runs its own Valkey (or Redis fallback) daemon strictly as
// UID www-<site> inside llstack-site-<site>.slice, listening exclusively on a
// 0750/0770 Unix domain socket (/run/llstack/redis/<site>/redis.sock) with
// PrivateNetwork=yes and a per-site encrypted-at-rest password.
package redis

import (
	"context"
	"crypto/rand"
	"fmt"
	"math/big"
	"sync"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/crypto"
	"github.com/web-casa/llstack-panel/internal/store"
)

// PrivCaller is the narrow interface satisfied by *privclient.Client.
type PrivCaller interface {
	Call(ctx context.Context, op string, args map[string]any) (map[string]any, error)
}

const (
	DefaultMaxMemoryMB = 128
	MinMaxMemoryMB     = 16
	MaxMaxMemoryMB     = 16384
)

// StatusView combines persisted site_redis metadata with live runtime status from llstack-priv.
type StatusView struct {
	Enabled     bool   `json:"enabled"`
	Available   bool   `json:"available"`
	SiteID      string `json:"site_id"`
	Backend     string `json:"backend,omitempty"`
	SocketPath  string `json:"socket_path,omitempty"`
	ServiceName string `json:"service_name,omitempty"`
	SliceName   string `json:"slice_name,omitempty"`
	MaxMemoryMB int    `json:"max_memory_mb,omitempty"`
	Active      bool   `json:"active"`
	SocketReady bool   `json:"socket_ready"`
	Pong        bool   `json:"pong,omitempty"`
	LatencyMS   int64  `json:"latency_ms,omitempty"`
	PingError   string `json:"ping_error,omitempty"`
	UpdatedAt   string `json:"updated_at,omitempty"`
}

// EnableResult is returned once when enabling or rotating a site's per-user Valkey/Redis instance.
type EnableResult struct {
	StatusView
	Password string `json:"password"`
}

// Service manages per-site Valkey/Redis lifecycle via store + privclient + crypto + audit.
type Service struct {
	store  *store.Store
	priv   PrivCaller
	cipher *crypto.Cipher
	audit  *audit.Service

	mu      sync.Mutex
	siteMu  map[string]*sync.Mutex
}

// NewService constructs a Redis Service.
func NewService(st *store.Store, priv PrivCaller, cipher *crypto.Cipher, au *audit.Service) *Service {
	return &Service{store: st, priv: priv, cipher: cipher, audit: au, siteMu: map[string]*sync.Mutex{}}
}

func (s *Service) lockSite(siteID string) func() {
	s.mu.Lock()
	m, ok := s.siteMu[siteID]
	if !ok {
		m = &sync.Mutex{}
		s.siteMu[siteID] = m
	}
	s.mu.Unlock()
	m.Lock()
	return m.Unlock
}

// Get returns the current persisted and live runtime state for a site's per-user Valkey/Redis.
func (s *Service) Get(ctx context.Context, siteID string, ping bool) (*StatusView, error) {
	if err := s.requireSite(ctx, siteID); err != nil {
		return nil, err
	}
	rec, err := s.store.GetSiteRedis(ctx, siteID)
	if err != nil {
		return nil, err
	}
	view := &StatusView{
		Enabled: rec != nil,
		SiteID:  siteID,
	}
	if rec != nil {
		view.Backend = rec.Backend
		view.SocketPath = rec.SocketPath
		view.ServiceName = rec.ServiceName
		view.MaxMemoryMB = rec.MaxMemoryMB
		view.UpdatedAt = rec.UpdatedAt
	}
	if s.priv != nil {
		data, callErr := s.priv.Call(ctx, "redis.status", map[string]any{
			"site": siteID,
			"ping": ping && rec != nil,
		})
		if callErr != nil {
			view.PingError = fmt.Sprintf("status probe failed: %v", callErr)
		} else if data != nil {
			if v, ok := data["available"].(bool); ok {
				view.Available = v
			}
			if v, ok := data["backend"].(string); ok && v != "" && view.Backend == "" {
				view.Backend = v
			}
			if v, ok := data["socket_path"].(string); ok && v != "" && view.SocketPath == "" {
				view.SocketPath = v
			}
			if v, ok := data["service"].(string); ok && v != "" && view.ServiceName == "" {
				view.ServiceName = v
			}
			if v, ok := data["slice"].(string); ok {
				view.SliceName = v
			}
			if v, ok := data["active"].(bool); ok {
				view.Active = v
			}
			if v, ok := data["socket_ready"].(bool); ok {
				view.SocketReady = v
			}
			if v, ok := data["pong"].(bool); ok {
				view.Pong = v
			}
			if v, ok := data["latency_ms"].(float64); ok {
				view.LatencyMS = int64(v)
			}
			if v, ok := data["ping_error"].(string); ok {
				view.PingError = v
			}
		}
	}
	return view, nil
}

// Enable provisions or updates a site's isolated Valkey/Redis instance and returns its password once.
// Serialized per site; if persisting encrypted metadata fails, newly provisioned units are rolled back.
func (s *Service) Enable(ctx context.Context, siteID string, maxMemoryMB int, rotatePassword bool) (*EnableResult, error) {
	if err := s.requireSite(ctx, siteID); err != nil {
		return nil, err
	}
	if s.priv == nil {
		return nil, fmt.Errorf("privileged helper is unavailable")
	}
	if maxMemoryMB == 0 {
		maxMemoryMB = DefaultMaxMemoryMB
	}
	if maxMemoryMB < MinMaxMemoryMB || maxMemoryMB > MaxMaxMemoryMB {
		return nil, fmt.Errorf("max_memory_mb must be between %d and %d", MinMaxMemoryMB, MaxMaxMemoryMB)
	}

	unlock := s.lockSite(siteID)
	defer unlock()

	var password string
	existing, err := s.store.GetSiteRedis(ctx, siteID)
	if err != nil {
		return nil, err
	}
	if existing != nil && !rotatePassword && existing.PasswordEnc != "" {
		plain, decErr := s.cipher.Decrypt(existing.PasswordEnc)
		if decErr != nil {
			return nil, fmt.Errorf("decrypt existing redis password failed (pass rotate_password=true to reset): %w", decErr)
		}
		password = string(plain)
	}
	if password == "" {
		pw, genErr := generateRedisPassword(28)
		if genErr != nil {
			return nil, fmt.Errorf("generate redis password: %w", genErr)
		}
		password = pw
	}

	enc, err := s.cipher.Encrypt([]byte(password))
	if err != nil {
		return nil, err
	}

	data, err := s.priv.Call(ctx, "redis.apply", map[string]any{
		"site":          siteID,
		"max_memory_mb": maxMemoryMB,
		"password":      password,
	})
	if err != nil {
		return nil, fmt.Errorf("redis.apply: %w", err)
	}

	backend, _ := data["backend"].(string)
	if backend == "" {
		backend = "valkey"
	}
	sockPath, _ := data["socket_path"].(string)
	svcName, _ := data["service"].(string)
	sliceName, _ := data["slice"].(string)

	if err := s.store.UpsertSiteRedis(ctx, store.SiteRedis{
		SiteID:      siteID,
		Backend:     backend,
		SocketPath:  sockPath,
		MaxMemoryMB: maxMemoryMB,
		PasswordEnc: enc,
		ServiceName: svcName,
		Status:      "active",
	}); err != nil {
		// Roll back newly created daemon if DB persistence fails so no orphaned password-locked daemon remains.
		if existing == nil {
			_, _ = s.priv.Call(ctx, "redis.remove", map[string]any{"site": siteID})
		}
		return nil, err
	}

	s.audit.Write(ctx, audit.Event{
		Action: "redis.enable",
		Target: siteID,
		Extra: map[string]any{
			"backend":       backend,
			"max_memory_mb": maxMemoryMB,
			"service":       svcName,
			"slice":         sliceName,
			"rotated":       rotatePassword || existing == nil,
		},
	})

	return &EnableResult{
		StatusView: StatusView{
			Enabled:     true,
			Available:   true,
			SiteID:      siteID,
			Backend:     backend,
			SocketPath:  sockPath,
			ServiceName: svcName,
			SliceName:   sliceName,
			MaxMemoryMB: maxMemoryMB,
			Active:      true,
		},
		Password: password,
	}, nil
}

// Disable stops and removes a site's isolated Valkey/Redis instance.
func (s *Service) Disable(ctx context.Context, siteID string) error {
	if err := s.requireSite(ctx, siteID); err != nil {
		return err
	}
	if s.priv == nil {
		return fmt.Errorf("privileged helper is unavailable")
	}
	unlock := s.lockSite(siteID)
	defer unlock()

	if _, err := s.priv.Call(ctx, "redis.remove", map[string]any{"site": siteID}); err != nil {
		return fmt.Errorf("redis.remove: %w", err)
	}
	if err := s.store.DeleteSiteRedis(ctx, siteID); err != nil {
		return err
	}
	s.audit.Write(ctx, audit.Event{Action: "redis.disable", Target: siteID})
	return nil
}

// RevealPassword returns the decrypted Valkey/Redis password for a site (audited).
func (s *Service) RevealPassword(ctx context.Context, siteID string) (string, error) {
	if err := s.requireSite(ctx, siteID); err != nil {
		return "", err
	}
	rec, err := s.store.GetSiteRedis(ctx, siteID)
	if err != nil {
		return "", err
	}
	if rec == nil || rec.PasswordEnc == "" {
		return "", fmt.Errorf("per-site redis is not enabled for %s", siteID)
	}
	plain, err := s.cipher.Decrypt(rec.PasswordEnc)
	if err != nil {
		return "", err
	}
	s.audit.Write(ctx, audit.Event{Action: "redis.reveal_password", Target: siteID})
	return string(plain), nil
}

func (s *Service) requireSite(ctx context.Context, siteID string) error {
	st, err := s.store.GetSite(ctx, siteID)
	if err != nil {
		return err
	}
	if st == nil {
		return fmt.Errorf("site not found: %s", siteID)
	}
	return nil
}

// generateRedisPassword generates an unbiased cryptographically random password
// strictly from the safe ASCII alphabet accepted by opRedisApply. Never falls back to weak RNG.
func generateRedisPassword(n int) (string, error) {
	const alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789_-"
	maxIdx := big.NewInt(int64(len(alphabet)))
	b := make([]byte, n)
	for i := range b {
		idx, err := rand.Int(rand.Reader, maxIdx)
		if err != nil {
			return "", err
		}
		b[i] = alphabet[idx.Int64()]
	}
	return string(b), nil
}
