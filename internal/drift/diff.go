package drift

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"

	"github.com/web-casa/llstack-panel/internal/ols"
	"github.com/web-casa/llstack-panel/internal/site"
	"github.com/web-casa/llstack-panel/internal/store"
)

const (
	sevCritical = "critical"
	sevWarning  = "warning"
)

// buildDesiredVhost delegates to the single source-of-truth ols.BuildDesiredVhost
// shared across site.Manager, ssl.Service, php.Service, and drift.
func buildDesiredVhost(st *store.Site, domains []store.Domain, phpVersion string, nodeApps []store.NodeApp, certsRoot, acmeWebroot string) ols.Vhost {
	return ols.BuildDesiredVhost(st, domains, phpVersion, nodeApps, ols.DesiredVhostOptions{
		CertsRoot:        certsRoot,
		ACMEWebroot:      acmeWebroot,
		RequireCertFiles: true,
	})
}

// normalizedCPUMax formats limits.CPUMax identically to systemd CPUQuota quantization
// (1000us = 1% of 100000us period, minimum 1%) so drift diff and slice.apply converge.
func normalizedCPUMax(raw string) string {
	if raw == "" || raw == "max" {
		return "max"
	}
	us, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || us == 0 {
		return raw + " 100000"
	}
	pct := (us * 100) / 100000
	if pct < 1 {
		pct = 1
	}
	return fmt.Sprintf("%d 100000", pct*1000)
}

// desiredFor, site kaydından istek hâlini üretir. Docroot ve diğer
// türetilmiş değerler kullanıcıdan alınmaz — ols.RenderVhost üretir.
func desiredFor(st *store.Site, domains []store.Domain, phpVersion string, nodeApps []store.NodeApp, sitesRoot, certsRoot string, acmeWebroot ...string) (*desiredState, error) {
	wr := ""
	if len(acmeWebroot) > 0 {
		wr = acmeWebroot[0]
	}
	v := buildDesiredVhost(st, domains, phpVersion, nodeApps, certsRoot, wr)
	return desiredFromVhost(st, v, sitesRoot, certsRoot)
}

func desiredFromVhost(st *store.Site, v ols.Vhost, sitesRoot, certsRoot string) (*desiredState, error) {
	artifacts, err := ols.RenderVhost(sitesRoot, certsRoot, v)
	if err != nil {
		return nil, fmt.Errorf("desired vhost: %w", err)
	}
	if len(artifacts) != 2 {
		return nil, fmt.Errorf("desired vhost: beklenmeyen artifact sayısı %d", len(artifacts))
	}

	var limits site.Limits
	if err := json.Unmarshal([]byte(st.Limits), &limits); err != nil {
		return nil, fmt.Errorf("desired limits: %w", err)
	}

	cgroup := map[string]string{
		"cpu.max":     normalizedCPUMax(limits.CPUMax),
		"memory.max":  strconv.FormatUint(limits.MemoryMax, 10),
		"memory.high": strconv.FormatUint(limits.MemoryHigh, 10),
		"pids.max":    strconv.FormatUint(limits.PIDsMax, 10),
	}

	return &desiredState{
		VhostContent: string(artifacts[1].Content),
		User:         st.LinuxUser,
		Cgroup:       cgroup,
		DiskBlocks:   limits.DiskMB * 1024, // setquota 1 KiB blok birimi
		Inodes:       limits.Inodes,
		Dirs: map[string]os.FileMode{
			"home": 0o750,
			"logs": 0o750,
			"tmp":  0o700,
		},
	}, nil
}

// diff, istek hâli ile gerçek durumu karşılaştırır ve sapmaları döndürür.
func diff(d *desiredState, act actuals) []finding {
	out := []finding{}

	// 1) OLS vhost: içerik sapması kritiktir (elle düzenleme, silinme...).
	if act.VhostContent != d.VhostContent {
		out = append(out, finding{
			Resource: "ols.vhost", Severity: sevCritical,
			Expected: fmt.Sprintf("%d bytes desired", len(d.VhostContent)),
			Actual:   fmt.Sprintf("%d bytes actual", len(act.VhostContent)),
		})
	}

	// 2) Linux kullanıcısı: yoksa kritik — izolasyon sınırı çökmüş demektir.
	if !act.UserExists {
		out = append(out, finding{
			Resource: "linux.user", Severity: sevCritical,
			Expected: d.User, Actual: "user missing",
		})
	}

	// 3) cgroup limitleri.
	for _, k := range []string{"cpu.max", "memory.max", "memory.high", "pids.max"} {
		if act.Cgroup[k] != d.Cgroup[k] {
			out = append(out, finding{
				Resource: "cgroup." + k, Severity: sevWarning,
				Expected: d.Cgroup[k], Actual: act.Cgroup[k],
			})
		}
	}

	// 4) Quota: yalnızca quota ETKİNSE karşılaştırılır — etkin değilse bu
	//    bir kurulum sorunudur, drift değil (W13).
	if act.Quota.Available {
		if act.Quota.DiskBlocks != d.DiskBlocks {
			out = append(out, finding{
				Resource: "quota.disk", Severity: sevWarning,
				Expected: strconv.FormatUint(d.DiskBlocks, 10),
				Actual:   strconv.FormatUint(act.Quota.DiskBlocks, 10),
			})
		}
		if act.Quota.Inodes != d.Inodes {
			out = append(out, finding{
				Resource: "quota.inodes", Severity: sevWarning,
				Expected: strconv.FormatUint(d.Inodes, 10),
				Actual:   strconv.FormatUint(act.Quota.Inodes, 10),
			})
		}
	}

	// 5) Site dizinleri: varlık + mod.
	for _, name := range []string{"home", "logs", "tmp"} {
		wantMode := d.Dirs[name]
		got, ok := act.Dirs[name]
		switch {
		case !ok || !got.Exists:
			out = append(out, finding{
				Resource: "fs." + name, Severity: sevCritical,
				Expected: "directory present", Actual: "directory missing",
			})
		case got.Mode != wantMode:
			out = append(out, finding{
				Resource: "fs." + name, Severity: sevWarning,
				Expected: fmt.Sprintf("mod %o", wantMode), Actual: fmt.Sprintf("mod %o", got.Mode),
			})
		}
	}

	return out
}
