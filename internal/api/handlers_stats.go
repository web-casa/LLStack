package api

import (
	"net/http"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/mem"
)

// cpuSampleCache avoids blocking every GET /api/v1/system/stats request for 1 second
// inside cpu.Percent(time.Second, false). Samples refresh asynchronously on a 2s TTL
// so HTTP handlers return in <5ms while still exposing fresh CPU utilization.
var (
	cpuCacheMu      sync.Mutex
	cpuCachedUsage  float64
	cpuCachedCores  int
	cpuCachedAt     time.Time
	cpuRefreshing   bool
	cpuCacheTTL     = 2 * time.Second
)

func cachedCPUSnapshot() (float64, int) {
	cpuCacheMu.Lock()
	usage := cpuCachedUsage
	cores := cpuCachedCores
	stale := cpuCachedAt.IsZero() || time.Since(cpuCachedAt) >= cpuCacheTTL
	shouldRefresh := stale && !cpuRefreshing
	if shouldRefresh {
		cpuRefreshing = true
	}
	cpuCacheMu.Unlock()

	if shouldRefresh {
		// Non-blocking delta sample (interval=0) updates immediately on first read,
		// and a short 250ms background refresh keeps subsequent calls fresh without blocking HTTP.
		if cores == 0 {
			if c, err := cpu.Counts(true); err == nil {
				cores = c
			}
		}
		if p, err := cpu.Percent(0, false); err == nil && len(p) > 0 {
			usage = p[0]
		}
		cpuCacheMu.Lock()
		cpuCachedUsage = usage
		if cores > 0 {
			cpuCachedCores = cores
		}
		cpuCachedAt = time.Now()
		cpuCacheMu.Unlock()

		go func() {
			p, pErr := cpu.Percent(250*time.Millisecond, false)
			c, cErr := cpu.Counts(true)
			cpuCacheMu.Lock()
			if pErr == nil && len(p) > 0 {
				cpuCachedUsage = p[0]
			}
			if cErr == nil && c > 0 {
				cpuCachedCores = c
			}
			cpuCachedAt = time.Now()
			cpuRefreshing = false
			cpuCacheMu.Unlock()
		}()
	}

	return usage, cores
}

func (s *Server) handleSystemStats(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}

	cpuUsage, cpuCores := cachedCPUSnapshot()

	vMem, err := mem.VirtualMemory()
	ramUsage := 0.0
	ramTotal := uint64(0)
	ramUsed := uint64(0)
	if err == nil {
		ramUsage = vMem.UsedPercent
		ramTotal = vMem.Total
		ramUsed = vMem.Used
	}

	diskStat, err := disk.Usage("/")
	diskUsage := 0.0
	diskTotal := uint64(0)
	diskUsed := uint64(0)
	if err == nil {
		diskUsage = diskStat.UsedPercent
		diskTotal = diskStat.Total
		diskUsed = diskStat.Used
	}

	data := map[string]any{
		"cpu": map[string]any{
			"usage": cpuUsage,
			"cores": cpuCores,
		},
		"ram": map[string]any{
			"usage": ramUsage,
			"total": ramTotal,
			"used":  ramUsed,
		},
		"disk": map[string]any{
			"usage": diskUsage,
			"total": diskTotal,
			"used":  diskUsed,
		},
		"timestamp": time.Now().Unix(),
	}

	writeJSON(w, http.StatusOK, data)
}
