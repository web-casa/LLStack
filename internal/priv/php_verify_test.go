//go:build linux

package priv

import "testing"

func TestParseLsphpInfo(t *testing.T) {
	sample := `phpinfo()
PHP Version => 8.5.13
Server API => LiteSpeed V8.3
Loaded Configuration File => /srv/llstack/sites/m1test/conf/php.ini
disable_functions => exec,shell_exec => exec,shell_exec
max_execution_time => 0 => 60
memory_limit => 256M => 256M
open_basedir => /srv/llstack/sites/m1test/home:/srv/llstack/sites/m1test/tmp => /srv/llstack/sites/m1test/home:/srv/llstack/sites/m1test/tmp
post_max_size => 64M => 64M
upload_max_filesize => 64M => 64M
session.save_path => no value => no value
`
	got := parseLsphpInfo(sample)
	if got["php_version"] != "8.5.13" {
		t.Fatalf("php_version = %q", got["php_version"])
	}
	if got["loaded_ini"] != "/srv/llstack/sites/m1test/conf/php.ini" {
		t.Fatalf("loaded_ini = %q", got["loaded_ini"])
	}
	if got["max_execution_time"] != "60" {
		t.Fatalf("expected master max_execution_time=60, got %q", got["max_execution_time"])
	}
	if got["memory_limit"] != "256M" {
		t.Fatalf("memory_limit = %q", got["memory_limit"])
	}
	if got["session_save_path"] != "" {
		t.Fatalf("expected empty session_save_path for 'no value', got %q", got["session_save_path"])
	}
}
