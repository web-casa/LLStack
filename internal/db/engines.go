package db

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// EngineID constants for supported database engines.
const (
	EngineMariaDB    = "mariadb"
	EngineMySQL      = "mysql"
	EnginePercona    = "percona"
	EnginePostgreSQL = "postgresql"
)

// EngineVersionSpec describes one supported major/minor branch of a database engine.
type EngineVersionSpec struct {
	Version     string `json:"version"`
	Label       string `json:"label"`
	Recommended bool   `json:"recommended,omitempty"`
	LTS         bool   `json:"lts,omitempty"`
	EOL         bool   `json:"eol,omitempty"`
	New         bool   `json:"new,omitempty"`
}

// EngineInfo describes a database engine in the LLStack v2 support matrix and its live host status.
type EngineInfo struct {
	ID                 string              `json:"id"`
	Family             string              `json:"family"` // "mysql" | "postgresql"
	Name               string              `json:"name"`
	RecommendedVersion string              `json:"recommended_version"`
	Versions           []EngineVersionSpec `json:"versions"`
	Installed          bool                `json:"installed"`
	Configured         bool                `json:"configured"`
	Reachable          bool                `json:"reachable"`
}

// SupportedEngineMatrix returns the static LLStack v2 multi-engine database catalog:
// - MariaDB: 10.11, 11.4, 11.8, 12.3 LTS (default recommended)
// - MySQL: 8.0, 8.4 LTS (recommended), 9.7, 26.10
// - Percona Server: 8.0, 8.4 LTS (recommended), 9.7
// - PostgreSQL: 16, 17, 18 (default recommended), 19 (new)
func SupportedEngineMatrix() []EngineInfo {
	return []EngineInfo{
		{
			ID:                 EngineMariaDB,
			Family:             "mysql",
			Name:               "MariaDB",
			RecommendedVersion: "12.3",
			Versions: []EngineVersionSpec{
				{Version: "12.3", Label: "MariaDB 12.3 LTS", Recommended: true, LTS: true},
				{Version: "11.8", Label: "MariaDB 11.8 LTS", LTS: true},
				{Version: "11.4", Label: "MariaDB 11.4 LTS", LTS: true},
				{Version: "10.11", Label: "MariaDB 10.11 LTS", LTS: true},
			},
		},
		{
			ID:                 EngineMySQL,
			Family:             "mysql",
			Name:               "MySQL",
			RecommendedVersion: "8.4",
			Versions: []EngineVersionSpec{
				{Version: "8.4", Label: "MySQL 8.4 LTS", Recommended: true, LTS: true},
				{Version: "9.7", Label: "MySQL 9.7 Innovation"},
				{Version: "26.10", Label: "MySQL 26.10", New: true},
				{Version: "8.0", Label: "MySQL 8.0", EOL: true},
			},
		},
		{
			ID:                 EnginePercona,
			Family:             "mysql",
			Name:               "Percona Server",
			RecommendedVersion: "8.4",
			Versions: []EngineVersionSpec{
				{Version: "8.4", Label: "Percona Server 8.4 LTS", Recommended: true, LTS: true},
				{Version: "9.7", Label: "Percona Server 9.7"},
				{Version: "8.0", Label: "Percona Server 8.0", EOL: true},
			},
		},
		{
			ID:                 EnginePostgreSQL,
			Family:             "postgresql",
			Name:               "PostgreSQL",
			RecommendedVersion: "18",
			Versions: []EngineVersionSpec{
				{Version: "18", Label: "PostgreSQL 18", Recommended: true},
				{Version: "19", Label: "PostgreSQL 19", New: true},
				{Version: "17", Label: "PostgreSQL 17"},
				{Version: "16", Label: "PostgreSQL 16"},
			},
		},
	}
}

// NormalizeEngine canonicalizes an engine identifier (empty defaults to mariadb).
func NormalizeEngine(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "", EngineMariaDB:
		return EngineMariaDB, nil
	case EngineMySQL:
		return EngineMySQL, nil
	case EnginePercona:
		return EnginePercona, nil
	case EnginePostgreSQL, "postgres", "pg":
		return EnginePostgreSQL, nil
	default:
		return "", fmt.Errorf("unsupported database engine: %q (allowed: mariadb, mysql, percona, postgresql)", raw)
	}
}

// EngineFamily maps an engine ID to its wire-protocol family ("mysql" or "postgresql").
func EngineFamily(engine string) string {
	if strings.EqualFold(engine, EnginePostgreSQL) || strings.EqualFold(engine, "postgres") || strings.EqualFold(engine, "pg") {
		return EnginePostgreSQL
	}
	return "mysql"
}

func probeEngineInstalled(engineID string) bool {
	switch engineID {
	case EngineMariaDB:
		return fileExistsAny("/usr/sbin/mariadbd", "/usr/libexec/mariadbd", "/usr/bin/mariadb")
	case EngineMySQL:
		return fileExistsAny("/usr/sbin/mysqld", "/usr/libexec/mysqld") && !fileExistsAny("/usr/sbin/mariadbd", "/usr/bin/mariadb")
	case EnginePercona:
		return fileExistsAny("/usr/bin/percona-release", "/usr/lib64/mysql/plugin/audit_log.so")
	case EnginePostgreSQL:
		if fileExistsAny("/usr/bin/postgres", "/usr/bin/psql") {
			return true
		}
		matches, _ := filepath.Glob("/usr/pgsql-*/bin/postgres")
		return len(matches) > 0
	default:
		return false
	}
}

func fileExistsAny(paths ...string) bool {
	for _, p := range paths {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return true
		}
	}
	return false
}

// ListEngines returns the supported engine catalog enriched with configured/reachable/installed flags.
// Engine pings are bounded to 2s and deduplicated per wire-protocol engine instance, and fallback
// aliases (mysql/percona sharing MariaDB) are NOT falsely reported as separately installed/reachable.
func (s *Service) ListEngines(ctx context.Context) []EngineInfo {
	matrix := SupportedEngineMatrix()
	pingCache := map[Engine]bool{}
	pingOnce := func(eng Engine) bool {
		if res, ok := pingCache[eng]; ok {
			return res
		}
		pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		err := eng.Ping(pCtx)
		cancel()
		ok := err == nil
		pingCache[eng] = ok
		return ok
	}

	for i := range matrix {
		e := &matrix[i]
		e.Installed = probeEngineInstalled(e.ID)
		// Check directly registered engine first; only use fallback for MySQL/Percona if installed.
		eng := s.engines[e.ID]
		if eng == nil && e.ID == EngineMariaDB {
			eng = s.engine
		}
		if eng == nil && e.Installed {
			eng = s.engineFor(e.ID)
		}
		if eng != nil {
			e.Configured = true
			if pingOnce(eng) {
				e.Reachable = true
				e.Installed = true
			}
		}
	}
	return matrix
}
