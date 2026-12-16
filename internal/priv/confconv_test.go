package priv

import (
	"encoding/json"
	"testing"
)

func TestValidateLitehttpdConfConv(t *testing.T) {
	// Valid config + portmap
	raw, _ := json.Marshal(map[string]any{
		"apache_conf": "<VirtualHost *:80>\n  ServerName example.com\n  DocumentRoot /var/www/html\n</VirtualHost>\n",
		"portmap":     "80:8080,443:8443",
	})
	a, err := validateLitehttpdConfConv(raw)
	if err != nil || a.PortMap != "80:8080,443:8443" {
		t.Fatalf("expected valid confconv args, got a=%+v err=%v", a, err)
	}

	// Include directive MUST be rejected (anti-LFI)
	rawInc, _ := json.Marshal(map[string]any{
		"apache_conf": "Include /etc/shadow\n<VirtualHost *:80></VirtualHost>\n",
	})
	if _, err := validateLitehttpdConfConv(rawInc); err == nil {
		t.Fatal("expected Include directive to be rejected")
	}

	// IncludeOptional MUST be rejected
	rawIncOpt, _ := json.Marshal(map[string]any{
		"apache_conf": "  IncludeOptional /etc/httpd/conf.d/*.conf\n",
	})
	if _, err := validateLitehttpdConfConv(rawIncOpt); err == nil {
		t.Fatal("expected IncludeOptional directive to be rejected")
	}

	// Invalid portmap rejected
	rawBadPort, _ := json.Marshal(map[string]any{
		"apache_conf": "<VirtualHost *:80></VirtualHost>",
		"portmap":     "80:99999",
	})
	if _, err := validateLitehttpdConfConv(rawBadPort); err == nil {
		t.Fatal("expected out-of-range portmap to be rejected")
	}

	// Shell injection in portmap rejected
	rawShell, _ := json.Marshal(map[string]any{
		"apache_conf": "<VirtualHost *:80></VirtualHost>",
		"portmap":     "80:8080;id",
	})
	if _, err := validateLitehttpdConfConv(rawShell); err == nil {
		t.Fatal("expected shell metacharacters in portmap to be rejected")
	}
}
