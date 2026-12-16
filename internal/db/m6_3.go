package db

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strings"
)

const MaxSQLImportBytes = 64 << 20 // 64 MiB uncompressed SQL safety cap

var (
	reDangerousMariaDBStart    = regexp.MustCompile(`(?i)^\s*(USE\s+|CREATE\s+DATABASE\b|DROP\s+DATABASE\b|GRANT\s+|REVOKE\s+|CREATE\s+USER\b|ALTER\s+USER\b|SET\s+GLOBAL\b|LOAD\s+DATA\s+LOCAL\b)`)
	reDangerousMariaDBStmt     = regexp.MustCompile(`(?is)(^|;)\s*(USE\s+|CREATE\s+DATABASE\b|DROP\s+DATABASE\b|GRANT\s+|REVOKE\s+|CREATE\s+USER\b|ALTER\s+USER\b|SET\s+GLOBAL\b|LOAD\s+DATA\s+LOCAL\b)`)
	reDangerousMariaDBAnywhere = regexp.MustCompile(`(?is)\b(INTO\s+OUTFILE|INTO\s+DUMPFILE|LOAD_FILE\s*\()`)
	reMariaDBVersionComment    = regexp.MustCompile(`/\*![0-9]*`)
	reDefinerCreateStmt        = regexp.MustCompile(`(?i)^(\s*CREATE\s+(?:OR\s+REPLACE\s+)?(?:ALGORITHM\s*=\s*\S+\s+)?)DEFINER\s*=\s*[^\s]+\s+`)
	rePostgresCopyProgram      = regexp.MustCompile(`(?is)\bCOPY\b[^;]*\bPROGRAM\b`)
	rePostgresBackslashAfterSC = regexp.MustCompile(`;\s*\\`)
)

// DecompressIfGzip inspects magic bytes (0x1f 0x8b) and decompresses bounded to maxBytes.
func DecompressIfGzip(r io.Reader, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = MaxSQLImportBytes
	}
	br := bufio.NewReader(r)
	magic, err := br.Peek(2)
	var src io.Reader = br
	if err == nil && len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, gzErr := gzip.NewReader(br)
		if gzErr != nil {
			return nil, fmt.Errorf("invalid gzip stream: %w", gzErr)
		}
		defer gz.Close()
		src = gz
	}
	data, err := io.ReadAll(io.LimitReader(src, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read sql import: %w", err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("SQL import exceeds maximum allowed size (%d MiB)", maxBytes>>20)
	}
	return data, nil
}

// ValidateSafePostgresImport scans SQL text and REJECTS all psql backslash meta-commands
// (\!, \copy ... FROM PROGRAM, \i, \ir, \o, \g, \connect, \c, \setenv, etc.) to prevent
// command execution (psql RCE) or database switching during restore.
func ValidateSafePostgresImport(sqlBytes []byte) error {
	if bytes.ContainsRune(sqlBytes, 0) {
		return fmt.Errorf("SQL import contains NUL bytes")
	}
	// Cross-line statement check for multiline `COPY tbl FROM\nPROGRAM '...'` and `; \!cmd`.
	if rePostgresCopyProgram.Match(sqlBytes) {
		return fmt.Errorf("forbidden COPY ... PROGRAM statement (blocked for RCE protection)")
	}
	scanner := bufio.NewScanner(bytes.NewReader(sqlBytes))
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		trimmed := strings.TrimSpace(scanner.Text())
		if trimmed == "" || strings.HasPrefix(trimmed, "--") {
			continue
		}
		// Reject any leading psql meta-command (backslash commands), except COPY terminator "\."
		if strings.HasPrefix(trimmed, `\`) && trimmed != `\.` {
			return fmt.Errorf("forbidden psql meta-command at line %d (blocked for RCE protection)", lineNo)
		}
		// Reject mid-line psql meta-commands following a semicolon (e.g. `SELECT 1; \! id`).
		if rePostgresBackslashAfterSC.MatchString(trimmed) {
			return fmt.Errorf("forbidden inline psql meta-command after ';' at line %d", lineNo)
		}
		// Also block COPY ... FROM/TO PROGRAM anywhere in SQL
		upper := strings.ToUpper(trimmed)
		if strings.Contains(upper, "PROGRAM ") && strings.Contains(upper, "COPY ") {
			return fmt.Errorf("forbidden COPY PROGRAM statement at line %d", lineNo)
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("scan postgres sql: %w", err)
	}
	return nil
}

// SanitizeAndValidateMariaDBImport validates a MariaDB SQL import against cross-DB / privilege
// escalation statements (USE, CREATE/DROP DATABASE, GRANT, INTO OUTFILE, LOAD DATA LOCAL)
// and strips DEFINER clauses.
func SanitizeAndValidateMariaDBImport(sqlBytes []byte) ([]byte, error) {
	if bytes.ContainsRune(sqlBytes, 0) {
		return nil, fmt.Errorf("SQL import contains NUL bytes")
	}
	// Statement-level cross-line checks (catches `SELECT 1; DROP DATABASE x;` and multiline `INTO\nOUTFILE`).
	if reDangerousMariaDBStmt.Match(sqlBytes) || reDangerousMariaDBAnywhere.Match(sqlBytes) {
		return nil, fmt.Errorf("forbidden statement in MariaDB import")
	}
	var out bytes.Buffer
	scanner := bufio.NewScanner(bytes.NewReader(sqlBytes))
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && !strings.HasPrefix(trimmed, "--") {
			// Executable MySQL version comments (`/*!50000 ... */`) are executed by the server: validate inner SQL too!
			if reMariaDBVersionComment.MatchString(trimmed) {
				inner := reMariaDBVersionComment.ReplaceAllString(trimmed, "")
				inner = strings.ReplaceAll(inner, "*/", "")
				if reDangerousMariaDBStart.MatchString(inner) || reDangerousMariaDBStmt.MatchString(inner) || reDangerousMariaDBAnywhere.MatchString(inner) {
					return nil, fmt.Errorf("forbidden executable version-comment statement in MariaDB import at line %d", lineNo)
				}
			} else if !strings.HasPrefix(trimmed, "/*") {
				if reDangerousMariaDBStart.MatchString(trimmed) || reDangerousMariaDBAnywhere.MatchString(trimmed) {
					return nil, fmt.Errorf("forbidden statement in MariaDB import at line %d", lineNo)
				}
			}
		}
		// Strip DEFINER ONLY from CREATE statement headers (never corrupt string literals inside INSERT rows).
		if reDefinerCreateStmt.MatchString(line) {
			line = reDefinerCreateStmt.ReplaceAllString(line, "$1")
		}
		out.WriteString(line)
		out.WriteByte('\n')
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan mariadb sql: %w", err)
	}
	return out.Bytes(), nil
}

// StreamExportGzip exports a database as a gzip-compressed SQL stream directly on the panel side
// (bypassing short-timeout priv JSON RPC).
func StreamExportGzip(ctx context.Context, engine, dbName string, maria *MariaDBDumpEngine, pgDSN string, w io.Writer) error {
	if !validIdent.MatchString(dbName) {
		return fmt.Errorf("invalid database identifier: %q", dbName)
	}
	gz := gzip.NewWriter(w)
	defer gz.Close()

	switch engine {
	case "", "mariadb", "mysql":
		if maria == nil {
			return fmt.Errorf("mariadb dump engine not configured")
		}
		return maria.DumpDatabase(ctx, dbName, gz)
	case "postgresql", "postgres":
		bin, err := exec.LookPath("pg_dump")
		if err != nil {
			return fmt.Errorf("pg_dump not found on host")
		}
		args := []string{"--no-owner", "--no-privileges"}
		if pgDSN != "" {
			args = append(args, "--dbname="+pgDSN)
		} else {
			args = append(args, dbName)
		}
		cmd := exec.CommandContext(ctx, bin, args...)
		if pgDSN != "" {
			cmd.Env = append(cmd.Environ(), "PGDATABASE="+dbName)
		}
		cmd.Stdout = gz
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("pg_dump failed: %w: %s", err, strings.TrimSpace(stderr.String()))
		}
		return nil
	default:
		return fmt.Errorf("unsupported database engine: %q", engine)
	}
}
