//go:build linux

package priv

import (
	"strings"
	"testing"
)

func TestLimitedBufferCapsRunawayOutput(t *testing.T) {
	lb := newLimitedBuffer(1024)
	chunk := []byte(strings.Repeat("A", 4096))
	for range 100 {
		n, err := lb.Write(chunk)
		if err != nil || n != len(chunk) {
			t.Fatalf("Write returned (%d, %v)", n, err)
		}
	}
	out := lb.String()
	if len(out) > 1024+32 {
		t.Fatalf("expected bounded output <= 1056 bytes, got %d", len(out))
	}
	if !strings.HasSuffix(out, "...[output truncated]") {
		t.Fatalf("expected truncation marker, got suffix %q", out[len(out)-32:])
	}
}
