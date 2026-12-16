//go:build failpoint

package failpoint

import (
	"errors"
	"testing"
)

func TestFailpointArmFireOnceAndEnv(t *testing.T) {
	Reset()
	t.Cleanup(Reset)

	if err := Hit("site.create.vhost_apply"); err != nil {
		t.Fatalf("unarmed failpoint returned err: %v", err)
	}

	want := errors.New("boom")
	EnableOnceError("site.create.vhost_apply", want)
	if err := Hit("site.create.vhost_apply"); !errors.Is(err, want) {
		t.Fatalf("first hit = %v, want %v", err, want)
	}
	if err := Hit("site.create.vhost_apply"); err != nil {
		t.Fatalf("second hit after once should be nil, got %v", err)
	}

	LoadFromEnv("backup.create.before_upload=error:simulated-r2-drop")
	if err := Hit("backup.create.before_upload"); err == nil || err.Error() != "simulated-r2-drop" {
		t.Fatalf("env failpoint = %v, want simulated-r2-drop", err)
	}
}
