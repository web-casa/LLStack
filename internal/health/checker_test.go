package health

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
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
	if st.State != StateHealthy {
		t.Fatalf("expected state=%q, got %q", StateHealthy, st.State)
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
	if st.State != StateUnhealthy {
		t.Fatalf("expected state=%q, got %q", StateUnhealthy, st.State)
	}
}

func TestCheckOLS_CustomProbeStates(t *testing.T) {
	c := NewChecker(nil, nil, "http://127.0.0.1:1")

	cases := []struct {
		name      string
		in        Status
		wantOK    bool
		wantState string
	}{
		{
			name:      "healthy explicit",
			in:        Status{Name: "ols", OK: true, State: StateHealthy, Message: "rtreport fresh"},
			wantOK:    true,
			wantState: StateHealthy,
		},
		{
			name:      "degraded explicit",
			in:        Status{Name: "ols", OK: true, State: StateDegraded, Message: "rtreport stale"},
			wantOK:    true,
			wantState: StateDegraded,
		},
		{
			name:      "unhealthy explicit",
			in:        Status{Name: "ols", OK: false, State: StateUnhealthy, Message: "lshttpd inactive"},
			wantOK:    false,
			wantState: StateUnhealthy,
		},
		{
			name:      "default state normalization ok",
			in:        Status{OK: true},
			wantOK:    true,
			wantState: StateHealthy,
		},
		{
			name:      "default state normalization fail",
			in:        Status{OK: false},
			wantOK:    false,
			wantState: StateUnhealthy,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c.SetOLSProbe(func(ctx context.Context) Status {
				return tc.in
			})
			got := c.checkOLS(context.Background())
			if got.OK != tc.wantOK || got.State != tc.wantState || got.Name != "ols" {
				t.Fatalf("got %+v, want ok=%v state=%q name=ols", got, tc.wantOK, tc.wantState)
			}
		})
	}
}

func TestCheckOLS_ConnectionRefusedFallback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := "http://" + ln.Addr().String()
	_ = ln.Close()

	// When local lshttpd is alive, :7080 connection refused degrades gracefully.
	c := NewChecker(nil, nil, closedAddr)
	c.lshttpdAlive = func() bool { return true }
	st := c.checkOLS(context.Background())
	if !st.OK || st.State != StateDegraded {
		t.Fatalf("expected degraded OK when lshttpd is alive, got: %+v", st)
	}
	if !strings.Contains(st.Message, "7080") {
		t.Errorf("expected readable WebAdmin :7080 hint, got %q", st.Message)
	}

	// When local lshttpd is NOT alive, connection refused fails as unhealthy.
	c.lshttpdAlive = func() bool { return false }
	st = c.checkOLS(context.Background())
	if st.OK || st.State != StateUnhealthy {
		t.Fatalf("expected unhealthy when lshttpd is not alive, got: %+v", st)
	}
}
