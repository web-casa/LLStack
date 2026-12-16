package php

import (
	"strings"
	"testing"
)

func TestMergeIniPreservingSecurityDirectives(t *testing.T) {
	existing := `# Security hardened
open_basedir = /srv/llstack/sites/demo/home:/srv/llstack/sites/demo/tmp
disable_functions = exec,passthru,shell_exec,system
expose_php = Off
memory_limit = 128M
`
	merged, err := MergeIniPreservingSecurity(existing, map[string]string{
		"memory_limit":        "512M",
		"upload_max_filesize": "128M",
		"date.timezone":       "Asia/Shanghai",
	})
	if err != nil {
		t.Fatalf("MergeIniPreservingSecurity failed: %v", err)
	}
	for _, must := range []string{
		"open_basedir = /srv/llstack/sites/demo/home:/srv/llstack/sites/demo/tmp",
		"disable_functions = exec,passthru,shell_exec,system",
		"expose_php = Off",
		"memory_limit = 512M",
		"upload_max_filesize = 128M",
		"date.timezone = Asia/Shanghai",
	} {
		if !strings.Contains(merged, must) {
			t.Fatalf("expected merged ini to preserve/set %q, got:\n%s", must, merged)
		}
	}

	// Attempting to overwrite security-protected directives MUST be rejected!
	for _, forbidden := range []string{"open_basedir", "disable_functions", "expose_php"} {
		if _, err := MergeIniPreservingSecurity(existing, map[string]string{forbidden: "On"}); err == nil {
			t.Fatalf("expected editing protected directive %q to be rejected", forbidden)
		}
	}
}
