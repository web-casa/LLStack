package drift

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/web-casa/llstack-panel/internal/ols"
	"github.com/web-casa/llstack-panel/internal/site"
	"github.com/web-casa/llstack-panel/internal/store"
)

const (
	sevCritical = "critical"
	sevWarning  = "warning"
)

// buildDesiredVhost is the single source of truth shared by Scanner (desiredFor)
// and Repairer (Repair) so drift detection and repair always converge cleanly.
func buildDesiredVhost(st *store.Site, domains []store.Domain, phpVersion string, nodeApps []store.NodeApp, certsRoot, acmeWebroot string) ols.Vhost {
	aliases := []string{}
	sslOn := false
	mainDomain := st.Name
	for _, d := range domains {
		if d.Kind == "alias" {
			aliases = append(aliases, d.Domain)
		}
		if d.Kind == "main" {
			if d.Domain != "" {
				mainDomain = d.Domain
			}
			sslOn = d.SSLenabled == 1
		}
	}
	var flags struct {
		WAFEnabled  bool  `json:"waf_enabled"`
		EnableGzip  bool  `json:"enable_gzip"`
		TLSRedirect *bool `json:"tls_redirect"`
	}
	if st.FeatureFlags != "" {
		_ = json.Unmarshal([]byte(st.FeatureFlags), &flags)
	}
	v := ols.Vhost{
		SiteID:      st.ID,
		Domain:      mainDomain,
		Aliases:     aliases,
		PHPVersion:  phpVersion,
		IndexFiles:  []string{"index.php", "index.html"},
		WAF:         flags.WAFEnabled,
		EnableGzip:  flags.EnableGzip,
		ACMEWebroot: acmeWebroot,
	}
	for _, app := range nodeApps {
		if app.Status == "active" && app.Port > 0 {
			v.ProxyApps = append(v.ProxyApps, ols.ProxyApp{
				Name: app.AppName,
				Path: app.AppPath,
				Port: app.Port,
			})
		}
	}
	if sslOn && mainDomain != "" && certsRoot != "" {
		certPath := filepath.Join(certsRoot, mainDomain, "fullchain.pem")
		keyPath := filepath.Join(certsRoot, mainDomain, "privkey.pem")
		if _, err1 := os.Stat(certPath); err1 == nil {
			if _, err2 := os.Stat(keyPath); err2 == nil {
				v.SSL = &ols.SSLConfig{
					CertPath: filepath.ToSlash(certPath),
					KeyPath:  filepath.ToSlash(keyPath),
				}
				v.TLSRedirect = true
				if flags.TLSRedirect != nil {
					v.TLSRedirect = *flags.TLSRedirect
				}
			}
		}
	}
	return v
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
			Expected: fmt.Sprintf("%d bayt istek hâli", len(d.VhostContent)),
			Actual:   fmt.Sprintf("%d bayt gerçek içerik", len(act.VhostContent)),
		})
	}

	// 2) Linux kullanıcısı: yoksa kritik — izolasyon sınırı çökmüş demektir.
	if !act.UserExists {
		out = append(out, finding{
			Resource: "linux.user", Severity: sevCritical,
			Expected: d.User, Actual: "kullanıcı yok",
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
				Expected: "dizin var", Actual: "dizin yok",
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
