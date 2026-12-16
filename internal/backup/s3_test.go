package backup

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestIsBlockedS3Addr(t *testing.T) {
	blocked := []string{
		"169.254.169.254",
		"169.254.1.1",
		"0.0.0.0",
		"::",
		"fe80::1",
		"224.0.0.1",
		"::ffff:169.254.169.254",
	}
	for _, s := range blocked {
		if !isBlockedS3Addr(netip.MustParseAddr(s)) {
			t.Errorf("expected %s to be blocked", s)
		}
	}
	allowed := []string{
		"1.1.1.1",
		"10.0.0.5",
		"192.168.1.10",
		"2606:4700:4700::1111",
	}
	for _, s := range allowed {
		if isBlockedS3Addr(netip.MustParseAddr(s)) {
			t.Errorf("expected %s to be allowed", s)
		}
	}
}

func TestS3StorageRejectsRedirectsAndMetadataEndpoint(t *testing.T) {
	// 1. Metadata IP blocked before dial.
	metaS3 := NewS3Storage(S3Config{
		Endpoint:  "http://169.254.169.254",
		Bucket:    "latest",
		AccessKey: "k",
		SecretKey: "s",
	})
	err := metaS3.TestConnection(context.Background())
	if err == nil || !strings.Contains(err.Error(), "disallowed target IP") {
		t.Fatalf("expected metadata IP block, got %v", err)
	}

	// 2. HTTP redirect must NOT be followed (preventing SigV4 header leakage).
	var redirectedHit bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectedHit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/leak", http.StatusFound)
	}))
	defer redirector.Close()

	s3 := NewS3Storage(S3Config{
		Endpoint:  redirector.URL,
		Bucket:    "bkt",
		AccessKey: "ak",
		SecretKey: "sk",
	})
	if err := s3.TestConnection(context.Background()); err == nil {
		t.Fatal("expected redirect response to fail TestConnection rather than follow redirect")
	}
	if redirectedHit {
		t.Fatal("S3 client followed HTTP redirect and leaked request to redirect target")
	}
}
