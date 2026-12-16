package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// MaxReadOnlySQLBytes caps input SQL statement size.
	MaxReadOnlySQLBytes = 8192
	// MaxReadOnlyRows caps the maximum number of rows returned per query.
	MaxReadOnlyRows = 200
	// MaxReadOnlyCellBytes truncates individual oversized column values safely at UTF-8 rune boundaries.
	MaxReadOnlyCellBytes = 4096
	// ReadOnlyQueryTimeout bounds execution time per read-only query.
	ReadOnlyQueryTimeout = 5 * time.Second
)

// QueryResult holds the structured output of a read-only SQL console execution.
type QueryResult struct {
	Engine     string   `json:"engine"`
	Database   string   `json:"database"`
	Columns    []string `json:"columns"`
	Rows       [][]any  `json:"rows"`
	RowCount   int      `json:"row_count"`
	Truncated  bool     `json:"truncated"`
	DurationMS int64    `json:"duration_ms"`
}

var allowedFirstKeywords = map[string]bool{
	"SELECT":   true,
	"SHOW":     true,
	"DESCRIBE": true,
	"DESC":     true,
	"EXPLAIN":  true,
	"WITH":     true,
}

// forbiddenSQLFunctions blocks side-effect, file-I/O, lock, sequence-mutation, and DoS functions
// even when invoked via double-quoted or backtick-quoted identifiers (e.g. SELECT "pg_sleep"(5)).
var forbiddenSQLFunctions = map[string]bool{
	"LOAD_FILE": true, "BENCHMARK": true, "SLEEP": true,
	"GET_LOCK": true, "RELEASE_LOCK": true, "RELEASE_ALL_LOCKS": true,
	"PG_SLEEP": true, "PG_SLEEP_FOR": true, "PG_SLEEP_UNTIL": true,
	"PG_READ_FILE": true, "PG_READ_BINARY_FILE": true,
	"PG_LS_DIR": true, "PG_STAT_FILE": true,
	"PG_TERMINATE_BACKEND": true, "PG_CANCEL_BACKEND": true, "PG_RELOAD_CONF": true,
	"PG_NOTIFY": true, "PG_ADVISORY_LOCK": true, "PG_ADVISORY_LOCK_SHARED": true,
	"PG_ADVISORY_XACT_LOCK": true, "PG_ADVISORY_XACT_LOCK_SHARED": true,
	"PG_TRY_ADVISORY_LOCK": true, "PG_TRY_ADVISORY_XACT_LOCK": true,
	"LO_IMPORT": true, "LO_EXPORT": true, "LO_CREATE": true, "LO_UNLINK": true,
	"LO_GET": true, "LO_PUT": true, "LO_FROM_BYTEA": true,
	"DBLINK": true, "DBLINK_EXEC": true, "DBLINK_CONNECT": true,
	"SET_CONFIG": true, "NEXTVAL": true, "SETVAL": true,
	"QUERY_TO_XML": true, "QUERY_TO_XML_AND_XMLSCHEMA": true,
}

// forbiddenSQLTokens blocks mutating, DDL, file-access, locking, transaction-control, and admin keywords.
var forbiddenSQLTokens = map[string]bool{
	"INSERT": true, "UPDATE": true, "DELETE": true, "REPLACE": true, "MERGE": true, "UPSERT": true,
	"CREATE": true, "ALTER": true, "DROP": true, "TRUNCATE": true, "RENAME": true,
	"GRANT": true, "REVOKE": true, "SET": true, "CALL": true, "DO": true,
	"EXEC": true, "EXECUTE": true, "PREPARE": true, "DEALLOCATE": true,
	"LOCK": true, "UNLOCK": true, "FLUSH": true, "RESET": true, "PURGE": true,
	"KILL": true, "SHUTDOWN": true, "INSTALL": true, "UNINSTALL": true,
	"LOAD": true, "HANDLER": true, "IMPORT": true, "COPY": true,
	"VACUUM": true, "REINDEX": true, "CLUSTER": true, "ANALYZE": true,
	"COMMENT": true, "SECURITY": true, "LISTEN": true, "NOTIFY": true,
	"BEGIN": true, "COMMIT": true, "ROLLBACK": true, "SAVEPOINT": true, "START": true,
	"USE": true, "OUTFILE": true, "DUMPFILE": true, "INTO": true,
}

type sqlToken struct {
	text   string
	quoted bool
}

// ValidateReadOnlySQL enforces single-statement, strictly read-only SQL syntax.
// Returns the trimmed SQL statement without a trailing semicolon on success.
func ValidateReadOnlySQL(raw string) (string, error) {
	if len(raw) > MaxReadOnlySQLBytes {
		return "", fmt.Errorf("SQL query exceeds maximum size of %d bytes", MaxReadOnlySQLBytes)
	}
	if strings.ContainsRune(raw, '\x00') {
		return "", errors.New("SQL query must not contain NUL bytes")
	}

	tokens, cleaned, err := tokenizeReadOnlySQL(raw)
	if err != nil {
		return "", err
	}
	if len(tokens) == 0 {
		return "", errors.New("SQL query is empty")
	}

	if tokens[0].quoted {
		return "", errors.New("SQL query must begin with an unquoted read-only keyword")
	}
	first := strings.ToUpper(tokens[0].text)
	if !allowedFirstKeywords[first] {
		return "", fmt.Errorf("only read-only SELECT/SHOW/DESCRIBE/EXPLAIN/WITH queries are allowed (got %q)", first)
	}

	for i, tok := range tokens {
		upper := strings.ToUpper(tok.text)
		// Block forbidden side-effect/DoS functions whether quoted or unquoted.
		if forbiddenSQLFunctions[upper] {
			return "", fmt.Errorf("forbidden function in read-only SQL: %s", upper)
		}
		if tok.quoted {
			continue
		}
		if forbiddenSQLTokens[upper] {
			return "", fmt.Errorf("forbidden keyword in read-only SQL: %s", upper)
		}
		// Block locking reads: FOR UPDATE / FOR SHARE / FOR NO KEY UPDATE / FOR KEY SHARE.
		if upper == "FOR" && i+1 < len(tokens) && !tokens[i+1].quoted {
			next := strings.ToUpper(tokens[i+1].text)
			if next == "UPDATE" || next == "SHARE" || next == "NO" || next == "KEY" {
				return "", errors.New("row-locking clauses (FOR UPDATE/SHARE) are forbidden in read-only SQL")
			}
		}
	}

	return cleaned, nil
}

// tokenizeReadOnlySQL extracts keyword and quoted-identifier tokens while strictly rejecting:
// - block comments (/* ... */ including MySQL /*! ... */ conditional comments)
// - line comments (-- or #)
// - PostgreSQL dollar-quoted strings ($ / $$)
// - PostgreSQL Unicode escape strings/identifiers (U&'...' / U&"...")
// - backslash escapes inside single-quoted strings
// - multiple statements (any semicolon except a single optional trailing semicolon)
func tokenizeReadOnlySQL(raw string) ([]sqlToken, string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, "", errors.New("SQL query is empty")
	}

	var tokens []sqlToken
	n := len(s)
	i := 0
	seenSemicolon := false

	for i < n {
		c := s[i]
		if seenSemicolon {
			if unicode.IsSpace(rune(c)) {
				i++
				continue
			}
			return nil, "", errors.New("multiple SQL statements are forbidden")
		}

		// Reject comments completely to eliminate comment-smuggling bypasses (e.g. /*!50000 DROP*/).
		if c == '/' && i+1 < n && s[i+1] == '*' {
			return nil, "", errors.New("block comments (/* ... */) are forbidden in read-only SQL")
		}
		if c == '-' && i+1 < n && s[i+1] == '-' {
			return nil, "", errors.New("line comments (--) are forbidden in read-only SQL")
		}
		if c == '#' {
			return nil, "", errors.New("hash comments (#) are forbidden in read-only SQL")
		}
		// Reject PostgreSQL dollar-quoted strings.
		if c == '$' {
			return nil, "", errors.New("dollar-quoted strings ($) are forbidden in read-only SQL")
		}
		// Reject PostgreSQL Unicode escape prefixes U&"..." / U&'...'.
		if (c == 'u' || c == 'U') && i+2 < n && s[i+1] == '&' && (s[i+2] == '"' || s[i+2] == '\'') {
			return nil, "", errors.New("Unicode escape literals/identifiers (U&) are forbidden in read-only SQL")
		}

		// Semicolon: only allowed as the final non-whitespace character.
		if c == ';' {
			seenSemicolon = true
			i++
			continue
		}

		// Single-quoted string literal: accept standard SQL '' escaping only.
		// Backslashes inside string literals are rejected to prevent MySQL vs PostgreSQL
		// quote-escaping parser differentials.
		if c == '\'' {
			i++
			closed := false
			for i < n {
				if s[i] == '\\' {
					return nil, "", errors.New("backslash escapes inside string literals are forbidden in read-only SQL")
				}
				if s[i] == '\'' {
					if i+1 < n && s[i+1] == '\'' {
						i += 2 // escaped ''
						continue
					}
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, "", errors.New("unterminated single-quoted string literal")
			}
			continue
		}

		// Double-quoted or backtick identifier: record unescaped text so forbidden functions
		// like "pg_sleep"() or `sleep`() cannot bypass validation via quoting.
		if c == '"' || c == '`' {
			quote := c
			i++
			var ident strings.Builder
			closed := false
			for i < n {
				if s[i] == quote {
					if i+1 < n && s[i+1] == quote {
						ident.WriteByte(quote)
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				ident.WriteByte(s[i])
				i++
			}
			if !closed {
				return nil, "", errors.New("unterminated quoted identifier")
			}
			tokens = append(tokens, sqlToken{text: ident.String(), quoted: true})
			continue
		}

		// Unquoted keyword / identifier token.
		if isSQLIdentStart(c) {
			start := i
			i++
			for i < n && isSQLIdentPart(s[i]) {
				i++
			}
			tokens = append(tokens, sqlToken{text: s[start:i], quoted: false})
			continue
		}

		i++
	}

	cleaned := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), ";"))
	return tokens, cleaned, nil
}

func isSQLIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func isSQLIdentPart(b byte) bool {
	return isSQLIdentStart(b) || (b >= '0' && b <= '9')
}

// runReadOnlyQueryOnDB executes a validated SQL statement inside a READ ONLY transaction
// with a strict timeout and row cap, rolling back unconditionally upon completion.
func runReadOnlyQueryOnDB(ctx context.Context, sqlDB *sql.DB, engine, dbName, query string) (*QueryResult, error) {
	cleaned, err := ValidateReadOnlySQL(query)
	if err != nil {
		return nil, err
	}

	qCtx, cancel := context.WithTimeout(ctx, ReadOnlyQueryTimeout)
	defer cancel()

	start := time.Now()
	tx, err := sqlDB.BeginTx(qCtx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("begin read-only transaction: %w", err)
	}
	defer tx.Rollback()

	if EngineFamily(engine) == EnginePostgreSQL {
		if _, err := tx.ExecContext(qCtx, "SET LOCAL statement_timeout = '5000ms'"); err != nil {
			return nil, fmt.Errorf("set statement_timeout: %w", err)
		}
	} else {
		// MariaDB uses max_statement_time (seconds); MySQL/Percona use max_execution_time (ms).
		if _, err := tx.ExecContext(qCtx, "SET SESSION max_statement_time = 5"); err != nil {
			_, _ = tx.ExecContext(qCtx, "SET SESSION max_execution_time = 5000")
		}
	}

	rows, err := tx.QueryContext(qCtx, cleaned)
	if err != nil {
		return nil, fmt.Errorf("query execution: %w", err)
	}
	defer rows.Close()

	cols, err := rows.Columns()
	if err != nil {
		return nil, fmt.Errorf("columns: %w", err)
	}

	resultRows := make([][]any, 0, 32)
	truncated := false
	for rows.Next() {
		if len(resultRows) >= MaxReadOnlyRows {
			truncated = true
			break
		}
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, fmt.Errorf("scan row: %w", err)
		}
		row := make([]any, len(cols))
		for i, v := range vals {
			row[i] = normalizeSQLValue(v)
		}
		resultRows = append(resultRows, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows: %w", err)
	}

	return &QueryResult{
		Engine:     engine,
		Database:   dbName,
		Columns:    cols,
		Rows:       resultRows,
		RowCount:   len(resultRows),
		Truncated:  truncated,
		DurationMS: time.Since(start).Milliseconds(),
	}, nil
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "...[truncated]"
}

func normalizeSQLValue(v any) any {
	switch x := v.(type) {
	case nil:
		return nil
	case []byte:
		return truncateUTF8(string(x), MaxReadOnlyCellBytes)
	case string:
		return truncateUTF8(x, MaxReadOnlyCellBytes)
	case time.Time:
		return x.UTC().Format(time.RFC3339)
	default:
		return x
	}
}
