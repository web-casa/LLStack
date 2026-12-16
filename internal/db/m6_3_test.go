package db

import (
	"bytes"
	"compress/gzip"
	"strings"
	"testing"
)

func TestValidateSafePostgresImportBlocksPsqlRCE(t *testing.T) {
	validSQL := []byte("CREATE TABLE t1 (id int);\nINSERT INTO t1 VALUES (1);\nCOPY t1 FROM stdin;\n2\n\\.\n")
	if err := ValidateSafePostgresImport(validSQL); err != nil {
		t.Fatalf("valid postgres sql should pass, got: %v", err)
	}

	attacks := []string{
		"\\! id > /tmp/pwned\n",
		"  \\! /bin/sh -c 'whoami'\n",
		"\\copy t1 FROM PROGRAM 'id'\n",
		"\\i /etc/passwd\n",
		"\\connect postgres\n",
		"\\c otherdb\n",
		"COPY t1 FROM PROGRAM 'cat /etc/shadow';\n",
	}
	for _, atk := range attacks {
		if err := ValidateSafePostgresImport([]byte(atk)); err == nil {
			t.Fatalf("expected postgres attack %q to be rejected", atk)
		}
	}
}

func TestSanitizeAndValidateMariaDBImport(t *testing.T) {
	valid := []byte("CREATE DEFINER=`root`@`localhost` VIEW v1 AS SELECT 1;\nINSERT INTO posts VALUES (1);\n")
	cleaned, err := SanitizeAndValidateMariaDBImport(valid)
	if err != nil {
		t.Fatalf("valid mariadb sql failed: %v", err)
	}
	if strings.Contains(string(cleaned), "DEFINER=") {
		t.Fatalf("expected DEFINER stripped, got: %s", cleaned)
	}

	attacks := []string{
		"USE mysql;\nSELECT * FROM user;\n",
		"DROP DATABASE other_tenant;\n",
		"GRANT ALL PRIVILEGES ON *.* TO 'evil'@'%';\n",
		"LOAD DATA LOCAL INFILE '/etc/passwd' INTO TABLE t;\n",
		"SELECT 'shell' INTO OUTFILE '/tmp/x.php';\n",
	}
	for _, atk := range attacks {
		if _, err := SanitizeAndValidateMariaDBImport([]byte(atk)); err == nil {
			t.Fatalf("expected mariadb attack %q to be rejected", atk)
		}
	}
}

func TestDecompressIfGzip(t *testing.T) {
	var gzBuf bytes.Buffer
	zw := gzip.NewWriter(&gzBuf)
	_, _ = zw.Write([]byte("SELECT 42;\n"))
	_ = zw.Close()

	got, err := DecompressIfGzip(&gzBuf, 1024)
	if err != nil {
		t.Fatalf("gzip decompress failed: %v", err)
	}
	if string(got) != "SELECT 42;\n" {
		t.Fatalf("unexpected sql: %q", string(got))
	}
}
