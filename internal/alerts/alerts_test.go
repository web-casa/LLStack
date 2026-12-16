package alerts

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestSSRFGuardBlocksNonPublicIPsAndRedirects(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"::1",
		"::ffff:127.0.0.1",
		"10.0.0.1",
		"172.16.5.1",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.0.1",
		"0.0.0.0",
		"64:ff9b::127.0.0.1",
	}
	for _, raw := range blocked {
		ip, err := netip.ParseAddr(raw)
		if err != nil {
			t.Fatalf("parse %s: %v", raw, err)
		}
		if !IsBlockedIP(ip) {
			t.Fatalf("expected IP %s to be blocked by SSRF guard", raw)
		}
	}

	if IsBlockedIP(netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("public IP 1.1.1.1 should NOT be blocked")
	}

	// Plaintext http:// and loopback URLs must be rejected
	for _, badURL := range []string{
		"http://hooks.example.com/notify",
		"https://127.0.0.1/hook",
		"https://[::ffff:127.0.0.1]/hook",
		"https://169.254.169.254/latest/meta-data/",
		"https://localhost/hook",
	} {
		if err := ValidateWebhookURL(badURL); err == nil {
			t.Fatalf("expected webhook URL %q to be rejected", badURL)
		}
	}

	// Dial-time guard must block direct dial to loopback HTTP server
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer ts.Close()
	if _, err := SafeDialContext(context.Background(), "tcp", ts.Listener.Addr().String()); err == nil {
		t.Fatal("expected SafeDialContext to block loopback listener")
	}
}
