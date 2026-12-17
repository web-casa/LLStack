package health

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCheckOLS_AcceptsWebAdminHTTPRedirectWithoutFollowingUntrustedHTTPS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "LiteSpeed")
		http.Redirect(w, r, "https://127.0.0.1:1/login.php", http.StatusMovedPermanently)
	}))
	defer srv.Close()

	c := NewChecker(nil, nil, srv.URL)
	st := c.checkOLS(context.Background())
	if !st.OK {
		t.Fatalf("expected HTTP 301 from LiteHTTPD WebAdmin to be healthy, got: %+v", st)
	}
}

func TestCheckOLS_Rejects5xx(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()

	c := NewChecker(nil, nil, srv.URL)
	st := c.checkOLS(context.Background())
	if st.OK {
		t.Fatalf("expected HTTP 502 to fail OLS health check, got: %+v", st)
	}
}
