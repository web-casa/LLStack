package optimizer

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/mem"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/store"
)

// PrivCaller is the narrow IPC interface to llstack-priv.
type PrivCaller interface {
	Call(ctx context.Context, op string, args map[string]any) (map[string]any, error)
}

// Supported tiers and services.
var (
	ValidTiers    = []string{"micro", "small", "medium", "large", "xlarge", "xxlarge"}
	ValidServices = []string{"php", "mariadb", "postgresql", "redis", "litehttpd"}
)

// HardwareProfile describes live host CPU/RAM capacity and the auto-matched preset tier.
type HardwareProfile struct {
	CPUCores        int              `json:"cpu_cores"`
	TotalRAMMB      uint64           `json:"total_ram_mb"`
	AvailableRAMMB  uint64           `json:"available_ram_mb"`
	TotalRAMGB      float64          `json:"total_ram_gb"`
	RecommendedTier string           `json:"recommended_tier"`
	ProbeError      string           `json:"probe_error,omitempty"`
	Tiers           []TierDescriptor `json:"tiers"`
}

// TierDescriptor explains each preset tier for the UI selector.
type TierDescriptor struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	MinRAMMB    uint64 `json:"min_ram_mb"`
	MaxRAMMB    uint64 `json:"max_ram_mb"`
	Description string `json:"description"`
}

// ParamItem is a structured key/value pair for rendering in UI tables.
type ParamItem struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// ServiceRecommendation contains live config, tuned drop-in config, and unified diff.
type ServiceRecommendation struct {
	Service            string      `json:"service"`
	Tier               string      `json:"tier"`
	TargetPath         string      `json:"target_path"`
	ApplyNote          string      `json:"apply_note,omitempty"`
	Exists             bool        `json:"exists"`
	Changed            bool        `json:"changed"`
	CurrentContent     string      `json:"current_content"`
	RecommendedContent string      `json:"recommended_content"`
	Diff               string      `json:"diff"`
	Parameters         []ParamItem `json:"parameters"`
}

// ApplyRequest configures a single-service optimization apply operation.
type ApplyRequest struct {
	Service    string `json:"service"`
	Tier       string `json:"tier"`
	PHPVersion string `json:"php_version,omitempty"`
	Reload     bool   `json:"reload"`
	Actor      string `json:"-"`
}

// ApplyResult summarizes the outcome of Apply or Rollback.
type ApplyResult struct {
	Snapshot   store.OptimizerSnapshot `json:"snapshot"`
	TargetPath string                  `json:"target_path"`
	Reloaded   bool                    `json:"reloaded"`
	Removed    bool                    `json:"removed,omitempty"`
}

// HardwareProbe allows deterministic injection in tests.
type HardwareProbe func(ctx context.Context) (cores int, totalMB, availMB uint64, err error)

// Service orchestrates hardware profiling, 5-service tuning presets, diff preview,
// atomic apply via llstack-priv, and snapshot rollback.
type Service struct {
	mu    sync.Mutex
	store *store.Store
	priv  PrivCaller
	audit *audit.Service
	probe HardwareProbe
}

// NewService constructs a 5-service configuration optimizer.
func NewService(st *store.Store, priv PrivCaller, au *audit.Service) *Service {
	return &Service{
		store: st,
		priv:  priv,
		audit: au,
		probe: defaultHardwareProbe,
	}
}

func defaultHardwareProbe(ctx context.Context) (int, uint64, uint64, error) {
	vm, err := mem.VirtualMemoryWithContext(ctx)
	if err != nil {
		return runtime.NumCPU(), 2048, 1024, err
	}
	cores, err := cpu.CountsWithContext(ctx, true)
	if err != nil || cores <= 0 {
		cores = runtime.NumCPU()
	}
	return cores, vm.Total / (1024 * 1024), vm.Available / (1024 * 1024), nil
}

// TierDescriptors returns metadata for all 6 hardware tiers.
func TierDescriptors() []TierDescriptor {
	return []TierDescriptor{
		{ID: "micro", Label: "Micro (<= 1 GB)", MinRAMMB: 0, MaxRAMMB: 1024, Description: "Entry VPS / single lightweight site"},
		{ID: "small", Label: "Small (2 GB)", MinRAMMB: 1025, MaxRAMMB: 2048, Description: "Small multi-site or single WordPress store"},
		{ID: "medium", Label: "Medium (4 GB)", MinRAMMB: 2049, MaxRAMMB: 4096, Description: "Production WordPress / WooCommerce workload"},
		{ID: "large", Label: "Large (8 GB)", MinRAMMB: 4097, MaxRAMMB: 8192, Description: "High-concurrency agency / multi-tenant node"},
		{ID: "xlarge", Label: "X-Large (16 GB)", MinRAMMB: 8193, MaxRAMMB: 16384, Description: "Dedicated database + high-traffic web cluster"},
		{ID: "xxlarge", Label: "XX-Large (32 GB+)", MinRAMMB: 16385, MaxRAMMB: 0, Description: "Bare-metal enterprise hosting server"},
	}
}

// ClassifyTier maps total RAM in MiB to one of the 6 preset tiers.
func ClassifyTier(totalRAMMB uint64) string {
	switch {
	case totalRAMMB <= 1280:
		return "micro"
	case totalRAMMB <= 2560:
		return "small"
	case totalRAMMB <= 5120:
		return "medium"
	case totalRAMMB <= 10240:
		return "large"
	case totalRAMMB <= 20480:
		return "xlarge"
	default:
		return "xxlarge"
	}
}

func isValidTier(tier string) bool {
	for _, t := range ValidTiers {
		if t == tier {
			return true
		}
	}
	return false
}

func isValidService(svc string) bool {
	for _, s := range ValidServices {
		if s == svc {
			return true
		}
	}
	return false
}

// Profile detects host CPU & RAM and returns the recommended tier.
func (s *Service) Profile(ctx context.Context) (HardwareProfile, error) {
	cores, totalMB, availMB, pErr := s.probe(ctx)
	if cores <= 0 {
		cores = 1
	}
	if totalMB == 0 {
		totalMB = 2048
	}
	prof := HardwareProfile{
		CPUCores:        cores,
		TotalRAMMB:      totalMB,
		AvailableRAMMB:  availMB,
		TotalRAMGB:      float64(totalMB) / 1024.0,
		RecommendedTier: ClassifyTier(totalMB),
		Tiers:           TierDescriptors(),
	}
	if pErr != nil {
		prof.ProbeError = pErr.Error()
	}
	return prof, nil
}

// Recommend builds tuned configurations and live unified diffs for all 5 services
// (or a single requested service if serviceFilter != "").
func (s *Service) Recommend(ctx context.Context, tier, serviceFilter, phpVersion string) ([]ServiceRecommendation, HardwareProfile, error) {
	prof, err := s.Profile(ctx)
	if err != nil {
		return nil, prof, err
	}
	if strings.TrimSpace(tier) == "" || tier == "auto" {
		tier = prof.RecommendedTier
	}
	if !isValidTier(tier) {
		return nil, prof, fmt.Errorf("invalid tier %q (allowed: %s)", tier, strings.Join(ValidTiers, ", "))
	}

	services := ValidServices
	if serviceFilter != "" {
		if !isValidService(serviceFilter) {
			return nil, prof, fmt.Errorf("invalid service %q (allowed: %s)", serviceFilter, strings.Join(ValidServices, ", "))
		}
		services = []string{serviceFilter}
	}

	out := make([]ServiceRecommendation, 0, len(services))
	for _, svc := range services {
		content, params := renderPreset(svc, tier, prof.CPUCores)
		curContent, targetPath, exists, readErr := s.readLiveConfig(ctx, svc, phpVersion)
		if readErr != nil {
			return nil, prof, fmt.Errorf("read live %s config: %w", svc, readErr)
		}
		diff := UnifiedDiff(curContent, content, targetPath)
		changed := strings.TrimSpace(curContent) != strings.TrimSpace(content)
		out = append(out, ServiceRecommendation{
			Service:            svc,
			Tier:               tier,
			TargetPath:         targetPath,
			ApplyNote:          serviceApplyNote(svc),
			Exists:             exists,
			Changed:            changed,
			CurrentContent:     curContent,
			RecommendedContent: content,
			Diff:               diff,
			Parameters:         params,
		})
	}
	return out, prof, nil
}

// Apply writes the preset drop-in for one service via llstack-priv, records a
// rollback snapshot, and automatically reverts if config reload fails.
func (s *Service) Apply(ctx context.Context, req ApplyRequest) (*ApplyResult, error) {
	if !isValidService(req.Service) {
		return nil, fmt.Errorf("invalid service %q", req.Service)
	}
	if s.priv == nil {
		return nil, errors.New("privileged helper is not connected")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	prof, _ := s.Profile(ctx)
	tier := strings.TrimSpace(req.Tier)
	if tier == "" || tier == "auto" {
		tier = prof.RecommendedTier
	}
	if !isValidTier(tier) {
		return nil, fmt.Errorf("invalid tier %q", tier)
	}

	prevContent, targetPath, _, err := s.readLiveConfig(ctx, req.Service, req.PHPVersion)
	if err != nil {
		return nil, fmt.Errorf("read current config: %w", err)
	}
	newContent, _ := renderPreset(req.Service, tier, prof.CPUCores)
	diff := UnifiedDiff(prevContent, newContent, targetPath)

	applyArgs := map[string]any{
		"service": req.Service,
		"content": newContent,
		"reload":  req.Reload,
	}
	if req.PHPVersion != "" {
		applyArgs["php_version"] = req.PHPVersion
	}

	resData, applyErr := s.priv.Call(ctx, "optimizer.apply", applyArgs)
	if applyErr != nil {
		// Automatic rollback uses an uncanceled background context so client disconnects
		// never abort recovery, and records exact revert status without swallowing errors.
		revertCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		defer cancel()
		revertArgs := map[string]any{
			"service": req.Service,
			"content": prevContent,
			"reload":  false,
		}
		if req.PHPVersion != "" {
			revertArgs["php_version"] = req.PHPVersion
		}
		_, revertErr := s.priv.Call(revertCtx, "optimizer.apply", revertArgs)
		snapStatus := "reverted_on_error"
		if revertErr != nil {
			snapStatus = "revert_failed"
		}

		_, _ = s.store.InsertOptimizerSnapshot(revertCtx, store.OptimizerSnapshot{
			Service:     req.Service,
			Tier:        tier,
			TargetPath:  targetPath,
			PrevContent: prevContent,
			NewContent:  newContent,
			DiffSummary: diff,
			Status:      snapStatus,
			CreatedBy:   req.Actor,
		})
		if s.audit != nil {
			extra := map[string]any{"tier": tier, "target_path": targetPath, "status": snapStatus, "error": applyErr.Error()}
			if revertErr != nil {
				extra["revert_error"] = revertErr.Error()
			}
			_ = s.audit.Write(revertCtx, audit.Event{
				User:   req.Actor,
				Action: "optimizer.apply",
				Target: req.Service,
				Result: "failed",
				Extra:  extra,
			})
		}
		if revertErr != nil {
			return nil, fmt.Errorf("apply %s optimizer failed (%v); automatic revert ALSO failed (%v)", req.Service, applyErr, revertErr)
		}
		return nil, fmt.Errorf("apply %s optimizer failed (auto-reverted): %w", req.Service, applyErr)
	}

	if tp, ok := resData["target_path"].(string); ok && tp != "" {
		targetPath = tp
	}
	reloaded, _ := resData["reloaded"].(bool)

	snap := store.OptimizerSnapshot{
		Service:     req.Service,
		Tier:        tier,
		TargetPath:  targetPath,
		PrevContent: prevContent,
		NewContent:  newContent,
		DiffSummary: diff,
		Status:      "applied",
		CreatedBy:   req.Actor,
	}
	snapCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	snapID, err := s.store.InsertOptimizerSnapshot(snapCtx, snap)
	if err != nil {
		revertCtx, rCancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		defer rCancel()
		revertArgs := map[string]any{
			"service": req.Service,
			"content": prevContent,
			"reload":  false,
		}
		if req.PHPVersion != "" {
			revertArgs["php_version"] = req.PHPVersion
		}
		_, revertErr := s.priv.Call(revertCtx, "optimizer.apply", revertArgs)
		if revertErr != nil {
			return nil, fmt.Errorf("record optimizer snapshot: %w (automatic revert ALSO failed: %v)", err, revertErr)
		}
		return nil, fmt.Errorf("record optimizer snapshot (auto-reverted): %w", err)
	}
	snap.ID = snapID

	if s.audit != nil {
		_ = s.audit.Write(snapCtx, audit.Event{
			User:   req.Actor,
			Action: "optimizer.apply",
			Target: req.Service,
			Result: "success",
			Extra: map[string]any{
				"snapshot_id": snapID,
				"tier":        tier,
				"target_path": targetPath,
				"reloaded":    reloaded,
			},
		})
	}
	return &ApplyResult{
		Snapshot:   snap,
		TargetPath: targetPath,
		Reloaded:   reloaded,
	}, nil
}

// Rollback restores prev_content from a stored snapshot via llstack-priv.
func (s *Service) Rollback(ctx context.Context, snapshotID int64, reload bool, actor string) (*ApplyResult, error) {
	if s.priv == nil {
		return nil, errors.New("privileged helper is not connected")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	snap, err := s.store.GetOptimizerSnapshot(ctx, snapshotID)
	if err != nil {
		return nil, err
	}
	if snap == nil {
		return nil, store.ErrNotFound
	}
	if snap.Status != "applied" {
		return nil, fmt.Errorf("snapshot %d cannot be rolled back (status=%s)", snapshotID, snap.Status)
	}

	args := map[string]any{
		"service": snap.Service,
		"content": snap.PrevContent,
		"reload":  reload,
	}
	if snap.Service == "php" {
		if ver := extractRemiVerFromPath(snap.TargetPath); ver != "" {
			args["php_version"] = ver
		}
	}
	resData, err := s.priv.Call(ctx, "optimizer.apply", args)
	if err != nil {
		if s.audit != nil {
			_ = s.audit.Write(ctx, audit.Event{
				User:   actor,
				Action: "optimizer.rollback",
				Target: snap.Service,
				Result: "failed",
				Extra:  map[string]any{"snapshot_id": snapshotID, "error": err.Error()},
			})
		}
		return nil, fmt.Errorf("rollback snapshot %d: %w", snapshotID, err)
	}

	statusCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	if err := s.store.UpdateOptimizerSnapshotStatus(statusCtx, snapshotID, "rolled_back"); err != nil {
		return nil, fmt.Errorf("update snapshot %d status after rollback: %w", snapshotID, err)
	}
	snap.Status = "rolled_back"
	reloaded, _ := resData["reloaded"].(bool)
	removed, _ := resData["removed"].(bool)

	if s.audit != nil {
		_ = s.audit.Write(ctx, audit.Event{
			User:   actor,
			Action: "optimizer.rollback",
			Target: snap.Service,
			Result: "success",
			Extra:  map[string]any{"snapshot_id": snapshotID, "target_path": snap.TargetPath, "removed": removed, "reloaded": reloaded},
		})
	}
	return &ApplyResult{
		Snapshot:   *snap,
		TargetPath: snap.TargetPath,
		Reloaded:   reloaded,
		Removed:    removed,
	}, nil
}

// ListSnapshots returns recent optimizer apply/rollback snapshots.
func (s *Service) ListSnapshots(ctx context.Context, limit int) ([]store.OptimizerSnapshot, error) {
	return s.store.ListOptimizerSnapshots(ctx, limit)
}

func (s *Service) readLiveConfig(ctx context.Context, service, phpVersion string) (content, targetPath string, exists bool, err error) {
	if s.priv == nil {
		return "", defaultDisplayPath(service), false, nil
	}
	args := map[string]any{"service": service}
	if service == "php" && phpVersion != "" {
		args["php_version"] = phpVersion
	}
	data, err := s.priv.Call(ctx, "optimizer.read", args)
	if err != nil {
		return "", "", false, err
	}
	content, _ = data["content"].(string)
	targetPath, _ = data["target_path"].(string)
	exists, _ = data["exists"].(bool)
	return content, targetPath, exists, nil
}

func defaultDisplayPath(service string) string {
	switch service {
	case "php":
		return "/etc/opt/remi/php85/php.d/99-llstack-optimizer.ini"
	case "mariadb":
		return "/etc/my.cnf.d/99-llstack-optimizer.cnf"
	case "postgresql":
		return "/var/lib/pgsql/data/conf.d/99-llstack-optimizer.conf"
	case "redis":
		return "/etc/llstack/redis-optimizer.conf"
	case "litehttpd":
		return "/etc/llstack/litehttpd-optimizer.conf"
	default:
		return ""
	}
}

func serviceApplyNote(service string) string {
	switch service {
	case "php":
		return "Writes REMI PHP php.d drop-in; takes effect on next per-site lsphp worker restart."
	case "mariadb":
		return "Writes /etc/my.cnf.d drop-in; enable reload to apply to running MariaDB."
	case "postgresql":
		return "Writes conf.d drop-in (requires include_dir='conf.d'); enable reload for dynamic parameters."
	case "redis":
		return "Writes managed Valkey/Redis tuning baseline under /etc/llstack/redis-optimizer.conf."
	case "litehttpd":
		return "Writes LiteHTTPD tuning profile under /etc/llstack/litehttpd-optimizer.conf; enable reload to notify LiteHTTPD."
	default:
		return ""
	}
}

func extractRemiVerFromPath(p string) string {
	const marker = "/etc/opt/remi/php"
	idx := strings.Index(p, marker)
	if idx < 0 {
		return ""
	}
	rest := p[idx+len(marker):]
	if len(rest) >= 2 && rest[0] == '8' && rest[1] >= '0' && rest[1] <= '9' {
		return rest[:2]
	}
	return ""
}

// renderPreset builds tuned configuration file text + structured parameters
// for all 5 services across all 6 hardware tiers.
func renderPreset(service, tier string, cores int) (string, []ParamItem) {
	if cores < 1 {
		cores = 1
	}
	switch service {
	case "php":
		return renderPHPPreset(tier)
	case "mariadb":
		return renderMariaDBPreset(tier)
	case "postgresql":
		return renderPostgreSQLPreset(tier, cores)
	case "redis":
		return renderRedisPreset(tier)
	case "litehttpd":
		return renderLiteHTTPDPreset(tier, cores)
	default:
		return "", nil
	}
}

func renderPHPPreset(tier string) (string, []ParamItem) {
	type phpCfg struct {
		mem, opMem, interned, maxFiles, realpath, maxExec, upload string
	}
	m := map[string]phpCfg{
		"micro":   {"128M", "64", "8", "10000", "2048K", "60", "32M"},
		"small":   {"256M", "128", "16", "20000", "4096K", "120", "64M"},
		"medium":  {"256M", "256", "16", "32531", "4096K", "180", "128M"},
		"large":   {"512M", "384", "32", "65407", "8192K", "300", "256M"},
		"xlarge":  {"512M", "512", "64", "130987", "16384K", "300", "512M"},
		"xxlarge": {"1024M", "1024", "64", "262237", "16384K", "600", "1024M"},
	}[tier]

	params := []ParamItem{
		{Key: "memory_limit", Value: m.mem},
		{Key: "max_execution_time", Value: m.maxExec},
		{Key: "max_input_vars", Value: "5000"},
		{Key: "upload_max_filesize", Value: m.upload},
		{Key: "post_max_size", Value: m.upload},
		{Key: "realpath_cache_size", Value: m.realpath},
		{Key: "realpath_cache_ttl", Value: "300"},
		{Key: "opcache.enable", Value: "1"},
		{Key: "opcache.memory_consumption", Value: m.opMem},
		{Key: "opcache.interned_strings_buffer", Value: m.interned},
		{Key: "opcache.max_accelerated_files", Value: m.maxFiles},
		{Key: "opcache.validate_timestamps", Value: "1"},
		{Key: "opcache.revalidate_freq", Value: "2"},
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "; Managed by LLStack Optimizer (service=php, tier=%s)\n", tier)
	for _, p := range params {
		fmt.Fprintf(&sb, "%s = %s\n", p.Key, p.Value)
	}
	return sb.String(), params
}

func renderMariaDBPreset(tier string) (string, []ParamItem) {
	type dbCfg struct {
		bp, bpInst, logSize, maxConn, tableCache, tmpTable, threadCache, ioCap string
	}
	m := map[string]dbCfg{
		"micro":   {"192M", "1", "64M", "60", "400", "32M", "16", "200"},
		"small":   {"512M", "1", "128M", "100", "1024", "64M", "32", "400"},
		"medium":  {"1536M", "2", "256M", "200", "2048", "128M", "64", "800"},
		"large":   {"3584M", "4", "512M", "350", "4096", "256M", "128", "1500"},
		"xlarge":  {"7168M", "8", "1024M", "500", "8192", "512M", "192", "2500"},
		"xxlarge": {"16384M", "8", "2048M", "1000", "16384", "1024M", "256", "4000"},
	}[tier]

	params := []ParamItem{
		{Key: "innodb_buffer_pool_size", Value: m.bp},
		{Key: "innodb_buffer_pool_instances", Value: m.bpInst},
		{Key: "innodb_log_file_size", Value: m.logSize},
		{Key: "innodb_flush_log_at_trx_commit", Value: "2"},
		{Key: "innodb_flush_method", Value: "O_DIRECT"},
		{Key: "innodb_io_capacity", Value: m.ioCap},
		{Key: "max_connections", Value: m.maxConn},
		{Key: "table_open_cache", Value: m.tableCache},
		{Key: "tmp_table_size", Value: m.tmpTable},
		{Key: "max_heap_table_size", Value: m.tmpTable},
		{Key: "thread_cache_size", Value: m.threadCache},
		{Key: "slow_query_log", Value: "1"},
		{Key: "long_query_time", Value: "2"},
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "# Managed by LLStack Optimizer (service=mariadb, tier=%s)\n[mysqld]\n", tier)
	for _, p := range params {
		fmt.Fprintf(&sb, "%s = %s\n", p.Key, p.Value)
	}
	return sb.String(), params
}

func renderPostgreSQLPreset(tier string, cores int) (string, []ParamItem) {
	type pgCfg struct {
		shared, effective, work, maint, maxConn, walBuf string
	}
	m := map[string]pgCfg{
		"micro":   {"128MB", "384MB", "4MB", "64MB", "50", "4MB"},
		"small":   {"256MB", "768MB", "8MB", "128MB", "100", "8MB"},
		"medium":  {"1GB", "2GB", "16MB", "256MB", "150", "16MB"},
		"large":   {"2GB", "6GB", "32MB", "512MB", "250", "16MB"},
		"xlarge":  {"4GB", "12GB", "64MB", "1GB", "400", "16MB"},
		"xxlarge": {"8GB", "24GB", "128MB", "2GB", "600", "32MB"},
	}[tier]

	workers := cores
	if workers > 16 {
		workers = 16
	}
	if workers < 2 {
		workers = 2
	}
	gather := workers / 2
	if gather < 1 {
		gather = 1
	}

	params := []ParamItem{
		{Key: "shared_buffers", Value: m.shared},
		{Key: "effective_cache_size", Value: m.effective},
		{Key: "work_mem", Value: m.work},
		{Key: "maintenance_work_mem", Value: m.maint},
		{Key: "max_connections", Value: m.maxConn},
		{Key: "wal_buffers", Value: m.walBuf},
		{Key: "checkpoint_completion_target", Value: "0.9"},
		{Key: "random_page_cost", Value: "1.1"},
		{Key: "effective_io_concurrency", Value: "200"},
		{Key: "max_worker_processes", Value: fmt.Sprintf("%d", workers)},
		{Key: "max_parallel_workers", Value: fmt.Sprintf("%d", workers)},
		{Key: "max_parallel_workers_per_gather", Value: fmt.Sprintf("%d", gather)},
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "# Managed by LLStack Optimizer (service=postgresql, tier=%s)\n", tier)
	for _, p := range params {
		fmt.Fprintf(&sb, "%s = %s\n", p.Key, p.Value)
	}
	return sb.String(), params
}

func renderRedisPreset(tier string) (string, []ParamItem) {
	type rCfg struct {
		maxMem, backlog, defrag string
	}
	m := map[string]rCfg{
		"micro":   {"64mb", "128", "no"},
		"small":   {"128mb", "256", "no"},
		"medium":  {"256mb", "511", "no"},
		"large":   {"512mb", "511", "yes"},
		"xlarge":  {"1024mb", "1024", "yes"},
		"xxlarge": {"2048mb", "2048", "yes"},
	}[tier]

	params := []ParamItem{
		{Key: "maxmemory", Value: m.maxMem},
		{Key: "maxmemory-policy", Value: "allkeys-lru"},
		{Key: "tcp-backlog", Value: m.backlog},
		{Key: "timeout", Value: "300"},
		{Key: "tcp-keepalive", Value: "60"},
		{Key: "hz", Value: "10"},
		{Key: "lazyfree-lazy-eviction", Value: "yes"},
		{Key: "lazyfree-lazy-expire", Value: "yes"},
		{Key: "lazyfree-lazy-server-del", Value: "yes"},
		{Key: "activedefrag", Value: m.defrag},
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "# Managed by LLStack Optimizer (service=redis, tier=%s)\n", tier)
	for _, p := range params {
		fmt.Fprintf(&sb, "%s %s\n", p.Key, p.Value)
	}
	return sb.String(), params
}

func renderLiteHTTPDPreset(tier string, cores int) (string, []ParamItem) {
	type lCfg struct {
		maxConn, maxSSL, keepAlive, inMem, mmap, lsapiChildren string
	}
	m := map[string]lCfg{
		"micro":   {"1000", "500", "500", "10M", "20M", "10"},
		"small":   {"2000", "1000", "1000", "20M", "40M", "20"},
		"medium":  {"5000", "2500", "2000", "40M", "80M", "35"},
		"large":   {"10000", "5000", "4000", "80M", "160M", "60"},
		"xlarge":  {"20000", "10000", "8000", "160M", "320M", "100"},
		"xxlarge": {"50000", "25000", "10000", "320M", "640M", "160"},
	}[tier]

	params := []ParamItem{
		{Key: "maxConnections", Value: m.maxConn},
		{Key: "maxSSLConnections", Value: m.maxSSL},
		{Key: "connTimeout", Value: "300"},
		{Key: "maxKeepAliveReq", Value: m.keepAlive},
		{Key: "keepAliveTimeout", Value: "5"},
		{Key: "enableGzipCompress", Value: "1"},
		{Key: "gzipCompressLevel", Value: "6"},
		{Key: "enableBrCompress", Value: "6"},
		{Key: "brStaticCompressLevel", Value: "6"},
		{Key: "enableZstdCompress", Value: "1"},
		{Key: "zstdCompressLevel", Value: "3"},
		{Key: "zstdAutoUpdateStatic", Value: "1"},
		{Key: "zstdStaticCompressLevel", Value: "3"},
		{Key: "maxCachedFileSize", Value: "4096"},
		{Key: "totalInMemCacheSize", Value: m.inMem},
		{Key: "maxMMapFileSize", Value: "256K"},
		{Key: "totalMMapCacheSize", Value: m.mmap},
		{Key: "lsapiMaxChildren", Value: m.lsapiChildren},
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "# Managed by LLStack Optimizer (service=litehttpd, tier=%s, cores=%d)\n", tier, cores)
	for _, p := range params {
		fmt.Fprintf(&sb, "%s %s\n", p.Key, p.Value)
	}
	return sb.String(), params
}

// UnifiedDiff produces a clean line-oriented unified diff between oldText and newText.
func UnifiedDiff(oldText, newText, label string) string {
	oldLines := splitLines(oldText)
	newLines := splitLines(newText)
	if len(oldLines) == len(newLines) {
		same := true
		for i := range oldLines {
			if oldLines[i] != newLines[i] {
				same = false
				break
			}
		}
		if same {
			return ""
		}
	}

	// LCS DP table (config drop-ins are <= 200 lines).
	m, n := len(oldLines), len(newLines)
	dp := make([][]int, m+1)
	for i := range dp {
		dp[i] = make([]int, n+1)
	}
	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			if oldLines[i] == newLines[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "--- current:%s\n+++ recommended:%s\n@@ -1,%d +1,%d @@\n", label, label, m, n)
	i, j := 0, 0
	for i < m && j < n {
		if oldLines[i] == newLines[j] {
			sb.WriteString(" " + oldLines[i] + "\n")
			i++
			j++
		} else if dp[i+1][j] >= dp[i][j+1] {
			sb.WriteString("-" + oldLines[i] + "\n")
			i++
		} else {
			sb.WriteString("+" + newLines[j] + "\n")
			j++
		}
	}
	for ; i < m; i++ {
		sb.WriteString("-" + oldLines[i] + "\n")
	}
	for ; j < n; j++ {
		sb.WriteString("+" + newLines[j] + "\n")
	}
	return sb.String()
}

func splitLines(s string) []string {
	s = strings.TrimRight(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}
