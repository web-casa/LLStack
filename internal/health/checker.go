// Package health, sistem sağlık kontrollerini uygular.
// OLS canlılık probu, MariaDB ping, sertifika süre uyarıları.
package health

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/web-casa/llstack-panel/internal/store"
)

const (
	StateHealthy   = "healthy"
	StateDegraded  = "degraded"
	StateUnhealthy = "unhealthy"
)

// Status, tek bir sağlık kontrolünün sonucu.
type Status struct {
	Name    string `json:"name"`
	OK      bool   `json:"ok"`
	State   string `json:"state,omitempty"` // healthy | degraded | unhealthy
	Message string `json:"message,omitempty"`
}

// Report, tüm sağlık kontrollerinin özeti.
type Report struct {
	Overall   bool     `json:"overall"`
	Checks    []Status `json:"checks"`
	CheckedAt string   `json:"checked_at"`
}

// Checker, sağlık kontrol servisi.
type Checker struct {
	st           *store.Store
	mariaDB      *sql.DB
	olsAddr      string // OLS WebAdmin adresi (genellikle http://127.0.0.1:7080)
	httpClient   *http.Client
	olsProbe     func(ctx context.Context) Status
	lshttpdAlive func() bool
}

// NewChecker creates a health Checker with a reusable pooled HTTP client (TLS verification enabled by default).
func NewChecker(st *store.Store, mariaDB *sql.DB, olsAddr string) *Checker {
	return &Checker{
		st:      st,
		mariaDB: mariaDB,
		olsAddr: olsAddr,
		httpClient: &http.Client{
			Timeout: 5 * time.Second,
			// Do not follow 301/302 redirects (e.g. LiteHTTPD WebAdmin http://127.0.0.1:7080 ->
			// https://127.0.0.1:7080 with a self-signed cert lacking IP SANs); a 3xx response
			// already confirms WebAdmin is live without relaxing TLS verification.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
			},
		},
		lshttpdAlive: defaultLSHTTPDAlive,
	}
}

// SetOLSProbe injects a custom OLS/LiteHTTPD liveness probe (e.g., querying
// llstack-priv for lshttpd.service state and .rtreport freshness), decoupling
// health checks from legacy WebAdmin port :7080.
func (c *Checker) SetOLSProbe(fn func(ctx context.Context) Status) {
	c.olsProbe = fn
}

// Run, tüm sağlık kontrollerini çalıştırır ve rapor döndürür.
func (c *Checker) Run(ctx context.Context) Report {
	var checks []Status
	all := true

	// 1. SQLite DB bağlantısı
	dbCheck := c.checkDB(ctx)
	if !dbCheck.OK {
		all = false
	}
	checks = append(checks, dbCheck)

	// 2. MariaDB bağlantısı
	if c.mariaDB != nil {
		mariaCheck := c.checkMariaDB(ctx)
		if !mariaCheck.OK {
			all = false
		}
		checks = append(checks, mariaCheck)
	}

	// 3. OLS canlılık probu
	olsCheck := c.checkOLS(ctx)
	if !olsCheck.OK {
		all = false
	}
	checks = append(checks, olsCheck)

	// 4. Sertifika süre uyarıları (30 gün içinde dolacaklar)
	certChecks := c.checkCerts(ctx)
	for _, cc := range certChecks {
		if !cc.OK {
			all = false
		}
		checks = append(checks, cc)
	}

	return Report{
		Overall:   all,
		Checks:    checks,
		CheckedAt: time.Now().UTC().Format(time.RFC3339),
	}
}

func (c *Checker) checkDB(ctx context.Context) Status {
	if err := c.st.Ping(ctx); err != nil {
		return Status{Name: "sqlite", OK: false, State: StateUnhealthy, Message: err.Error()}
	}
	return Status{Name: "sqlite", OK: true, State: StateHealthy}
}

func (c *Checker) checkMariaDB(ctx context.Context) Status {
	ctx2, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := c.mariaDB.PingContext(ctx2); err != nil {
		return Status{Name: "mariadb", OK: false, State: StateUnhealthy, Message: err.Error()}
	}
	return Status{Name: "mariadb", OK: true, State: StateHealthy}
}

func (c *Checker) checkOLS(ctx context.Context) Status {
	if c.olsProbe != nil {
		st := c.olsProbe(ctx)
		if st.Name == "" {
			st.Name = "ols"
		}
		if st.State == "" {
			if st.OK {
				st.State = StateHealthy
			} else {
				st.State = StateUnhealthy
			}
		}
		return st
	}

	if c.olsAddr == "" {
		return Status{Name: "ols", OK: true, State: StateHealthy, Message: "kontrol devre dışı"}
	}
	ctx2, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx2, http.MethodGet, c.olsAddr, nil)
	if err != nil {
		return Status{Name: "ols", OK: false, State: StateUnhealthy, Message: err.Error()}
	}
	client := c.httpClient
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		if isConnectionRefused(err) {
			aliveFn := c.lshttpdAlive
			if aliveFn == nil {
				aliveFn = defaultLSHTTPDAlive
			}
			if aliveFn() {
				return Status{
					Name:    "ols",
					OK:      true,
					State:   StateDegraded,
					Message: "WebAdmin probe connection refused (:7080 may be disabled), but local lshttpd appears active",
				}
			}
		}
		return Status{Name: "ols", OK: false, State: StateUnhealthy, Message: err.Error()}
	}
	resp.Body.Close()
	if resp.StatusCode >= 500 {
		return Status{Name: "ols", OK: false, State: StateUnhealthy, Message: fmt.Sprintf("HTTP %d", resp.StatusCode)}
	}
	return Status{Name: "ols", OK: true, State: StateHealthy}
}

func (c *Checker) checkCerts(ctx context.Context) []Status {
	// 30 gün içinde sürecek sertifikaları bul.
	threshold := time.Now().UTC().Add(30 * 24 * time.Hour).Format("2006-01-02T15:04:05.000Z")
	certs, err := c.st.ListSSLCertsExpiringBefore(ctx, threshold)
	if err != nil {
		return []Status{{Name: "ssl_certs", OK: false, State: StateUnhealthy, Message: err.Error()}}
	}
	if len(certs) == 0 {
		return []Status{{Name: "ssl_certs", OK: true, State: StateHealthy}}
	}
	var out []Status
	for _, cert := range certs {
		expiry := ""
		if cert.NotAfter.Valid {
			expiry = cert.NotAfter.String
		}
		out = append(out, Status{
			Name:    "ssl_cert:" + cert.SiteID,
			OK:      false,
			State:   StateUnhealthy,
			Message: fmt.Sprintf("sertifika %s tarihinde sona eriyor", expiry),
		})
	}
	return out
}

func isConnectionRefused(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, syscall.ECONNREFUSED) ||
		strings.Contains(strings.ToLower(err.Error()), "connection refused")
}

func defaultLSHTTPDAlive() bool {
	// 1. Check freshness of LiteHTTPD/OLS runtime report.
	if fi, err := os.Stat("/tmp/lshttpd/.rtreport"); err == nil && !fi.IsDir() {
		if time.Since(fi.ModTime()) <= 2*time.Minute {
			return true
		}
	}
	// 2. Fallback: verify lshttpd.pid points to a live lshttpd/openlitespeed/litespeed process.
	pidBytes, err := os.ReadFile("/tmp/lshttpd/lshttpd.pid")
	if err != nil {
		return false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(pidBytes)))
	if err != nil || pid <= 0 {
		return false
	}
	comm, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "comm"))
	if err != nil {
		return false
	}
	name := strings.ToLower(strings.TrimSpace(string(comm)))
	return strings.Contains(name, "lshttpd") ||
		strings.Contains(name, "openlitespeed") ||
		strings.Contains(name, "litespeed")
}
