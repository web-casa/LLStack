// Package metrics, site başına kaynak kullanımını toplar.
// cgroup CPU/RAM/PID değerleri + disk quota periyodik okunur, SQLite'a yazılır.
package metrics

import (
	"context"
	"fmt"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/web-casa/llstack-panel/internal/store"
)

type cpuSample struct {
	usageUsec uint64
	at        time.Time
}

// Collector, metrik toplama servisi.
type Collector struct {
	st                *store.Store
	cgroupBase        string
	sitesRoot         string
	interval          time.Duration
	prevCPU           map[string]cpuSample
	skipLocalDiskWalk bool
}

// SetSkipLocalDiskWalk disables direct filesystem walks under sitesRoot when
// running as the unprivileged llstack_t panel daemon (prevents SELinux AVCs
// and preserves strict tenant directory isolation).
func (c *Collector) SetSkipLocalDiskWalk(skip bool) {
	c.skipLocalDiskWalk = skip
}

// NewCollector, Collector oluşturur.
func NewCollector(st *store.Store, cgroupBase, sitesRoot string, interval time.Duration) *Collector {
	return &Collector{
		st:         st,
		cgroupBase: cgroupBase,
		sitesRoot:  sitesRoot,
		interval:   interval,
		prevCPU:    map[string]cpuSample{},
	}
}

// Run, interval'da bir tüm siteleri tarar ve metrikleri kaydeder.
// ctx iptal edildiğinde durur.
func (c *Collector) Run(ctx context.Context) {
	t := time.NewTicker(c.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.collectAll(ctx)
			// 25 saatten eski satırları temizle.
			_ = c.st.PruneMetrics(ctx)
		}
	}
}

func (c *Collector) collectAll(ctx context.Context) {
	sites, err := c.st.ListSites(ctx)
	if err != nil {
		return
	}
	for _, s := range sites {
		if s.Status != "active" {
			continue
		}
		m, err := c.collectSite(s.ID)
		if err != nil {
			continue
		}
		m.SiteID = s.ID
		_ = c.st.InsertMetric(ctx, m)
	}
}

func (c *Collector) resolveSiteCgroupDir(siteID string) string {
	// Prefer systemd per-site slice under llstack.slice/llstack-site.slice (EL9/EL10 M1+ architecture).
	safe := strings.ReplaceAll(siteID, "-", "_")
	sliceDir := path.Join("/sys/fs/cgroup/llstack.slice/llstack-site.slice", "llstack-site-"+safe+".slice")
	if st, err := os.Stat(sliceDir); err == nil && st.IsDir() {
		return sliceDir
	}
	return path.Join(c.cgroupBase, "sites", siteID)
}

func (c *Collector) collectSite(siteID string) (store.Metric, error) {
	m := store.Metric{}
	cgDir := c.resolveSiteCgroupDir(siteID)

	// CPU: cgroup cpu.stat -> delta usage_usec over elapsed wall time
	cpuStat := path.Join(cgDir, "cpu.stat")
	if usage, err := readCPUUsageUsec(cpuStat); err == nil {
		now := time.Now()
		if prev, ok := c.prevCPU[siteID]; ok && usage >= prev.usageUsec {
			dtUsec := float64(now.Sub(prev.at).Microseconds())
			if dtUsec > 0 {
				m.CPUPct = (float64(usage-prev.usageUsec) / dtUsec) * 100.0
			}
		}
		if c.prevCPU == nil {
			c.prevCPU = map[string]cpuSample{}
		}
		c.prevCPU[siteID] = cpuSample{usageUsec: usage, at: now}
	}

	// RAM: memory.current
	memCurrent := path.Join(cgDir, "memory.current")
	memBytes, _ := readUint64File(memCurrent)
	m.MemMB = float64(memBytes) / (1 << 20)

	// PID count: pids.current
	pidsCurrent := path.Join(cgDir, "pids.current")
	pids, _ := readUint64File(pidsCurrent)
	m.PIDs = int64(pids)

	// Disk usage: skip direct walk under sitesRoot when running strictly confined
	// as unprivileged llstack_t (tenant dirs are root:root 0711 + httpd_sys_rw_content_t).
	if !c.skipLocalDiskWalk && c.sitesRoot != "" {
		siteDir := path.Join(c.sitesRoot, siteID)
		diskBytes, inodes, _ := duDir(siteDir)
		m.DiskMB = float64(diskBytes) / (1 << 20)
		m.DiskInodes = int64(inodes)
	}

	return m, nil
}

func readUint64File(p string) (uint64, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
}

// readCPUUsageUsec reads cumulative usage_usec from cgroupv2 cpu.stat safely.
func readCPUUsageUsec(cpuStatPath string) (uint64, error) {
	b, err := os.ReadFile(cpuStatPath)
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "usage_usec" {
			return strconv.ParseUint(fields[1], 10, 64)
		}
	}
	return 0, fmt.Errorf("usage_usec bulunamadı")
}

// duDir, bir dizinin boyutunu ve inode sayısını hesaplar.
func duDir(dir string) (bytes uint64, inodes uint64, err error) {
	err = walkDir(dir, func(info os.FileInfo) {
		bytes += uint64(info.Size())
		inodes++
	})
	return
}

func walkDir(dir string, fn func(os.FileInfo)) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			continue
		}
		fn(info)
		if e.IsDir() {
			_ = walkDir(path.Join(dir, e.Name()), fn)
		}
	}
	return nil
}
