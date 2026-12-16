package staging

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/auth"
	"github.com/web-casa/llstack-panel/internal/privclient"
	"github.com/web-casa/llstack-panel/internal/site"
	"github.com/web-casa/llstack-panel/internal/store"
)

type Dependencies struct {
	Store   *store.Store
	Priv    *privclient.Client
	Audit   *audit.Service
	SiteMgr interface {
		Create(ctx context.Context, req site.CreateRequest) (string, error)
		Delete(ctx context.Context, id string) error
	}
}

type Service struct {
	deps      Dependencies
	mu        sync.Mutex
	siteLocks map[string]*sync.Mutex
}

func NewService(deps Dependencies) *Service {
	return &Service{deps: deps, siteLocks: make(map[string]*sync.Mutex)}
}

func (s *Service) lockSite(siteID string) func() {
	s.mu.Lock()
	if s.siteLocks == nil {
		s.siteLocks = make(map[string]*sync.Mutex)
	}
	l, ok := s.siteLocks[siteID]
	if !ok {
		l = &sync.Mutex{}
		s.siteLocks[siteID] = l
	}
	s.mu.Unlock()
	l.Lock()
	return l.Unlock
}

// CreateStaging creates a clone of the production site, inheriting PHP version, limits, and owner.
func (s *Service) CreateStaging(ctx context.Context, prodSiteID string, stagingDomain string) (*store.Site, error) {
	unlock := s.lockSite(prodSiteID)
	defer unlock()

	prod, err := s.deps.Store.GetSite(ctx, prodSiteID)
	if err != nil {
		return nil, fmt.Errorf("prod site error: %w", err)
	}
	if prod == nil {
		return nil, fmt.Errorf("production site not found: %s", prodSiteID)
	}
	if existing, _ := s.deps.Store.GetActiveStagingEnvironment(ctx, prodSiteID); existing != nil {
		return nil, fmt.Errorf("an active staging environment (%s) already exists for this site", existing.ID)
	}

	limits := site.DefaultLimits()
	if prod.Limits != "" {
		_ = json.Unmarshal([]byte(prod.Limits), &limits)
	}
	phpVer := "8.5"
	if prod.PHPVersionID.Valid {
		if pv, pvErr := s.deps.Store.GetPHPVersion(ctx, prod.PHPVersionID.Int64); pvErr == nil && pv != "" {
			phpVer = pv
		}
	}
	var ownerID int64
	if prod.UserID.Valid {
		ownerID = prod.UserID.Int64
	}

	// 1. Create a new site for staging
	stgSiteID, err := s.deps.SiteMgr.Create(ctx, site.CreateRequest{
		Domain:     stagingDomain,
		PHPVersion: phpVer,
		Limits:     limits,
		UserID:     ownerID,
	})
	if err != nil {
		return nil, fmt.Errorf("create staging site: %w", err)
	}

	stgSite, err := s.deps.Store.GetSite(ctx, stgSiteID)
	if err != nil || stgSite == nil {
		_ = s.deps.SiteMgr.Delete(ctx, stgSiteID)
		return nil, fmt.Errorf("get staging site: %w", err)
	}

	// 2. Clone files using privclient
	req := map[string]any{
		"src_site": prodSiteID,
		"dst_site": stgSite.ID,
	}
	_, err = s.deps.Priv.Call(ctx, "site.clone_files", req)
	if err != nil {
		_ = s.deps.SiteMgr.Delete(ctx, stgSite.ID)
		return nil, fmt.Errorf("file clone error: %w", err)
	}

	// 3. Record relationship (rollback staging site if DB insert fails)
	envID, err := auth.RandHex(16)
	if err != nil {
		_ = s.deps.SiteMgr.Delete(ctx, stgSite.ID)
		return nil, err
	}
	env := &store.StagingEnvironment{
		ID:               envID,
		ProductionSiteID: prod.ID,
		StagingSiteID:    stgSite.ID,
		Status:           "active",
	}
	if err := s.deps.Store.InsertStagingEnvironment(ctx, env); err != nil {
		_ = s.deps.SiteMgr.Delete(ctx, stgSite.ID)
		return nil, err
	}
	if s.deps.Audit != nil {
		_ = s.deps.Audit.Write(ctx, audit.Event{
			Action: "staging.create",
			Target: prod.ID,
			Result: "success",
			Extra:  map[string]any{"staging_site_id": stgSite.ID, "domain": stagingDomain},
		})
	}
	return stgSite, nil
}

// PushToProduction pushes files from a specific staging env (or the single active staging env when envID is empty) back to production.
func (s *Service) PushToProduction(ctx context.Context, prodSiteID, envID string) error {
	unlock := s.lockSite(prodSiteID)
	defer unlock()

	var (
		env *store.StagingEnvironment
		err error
	)
	if envID != "" {
		env, err = s.deps.Store.GetStagingEnvironmentForSite(ctx, prodSiteID, envID)
		if err != nil {
			return fmt.Errorf("staging environment %s not found: %w", envID, err)
		}
	} else {
		env, err = s.deps.Store.GetActiveStagingEnvironment(ctx, prodSiteID)
		if err != nil {
			return fmt.Errorf("no active staging found: %w", err)
		}
	}

	// Sync files from staging to production
	req := map[string]any{
		"src_site": env.StagingSiteID,
		"dst_site": prodSiteID,
	}
	_, err = s.deps.Priv.Call(ctx, "site.clone_files", req)
	if err != nil {
		return fmt.Errorf("file push error: %w", err)
	}
	if s.deps.Audit != nil {
		_ = s.deps.Audit.Write(ctx, audit.Event{
			Action: "staging.push",
			Target: prodSiteID,
			Result: "success",
			Extra:  map[string]any{"env_id": env.ID, "staging_site_id": env.StagingSiteID},
		})
	}
	return nil
}
