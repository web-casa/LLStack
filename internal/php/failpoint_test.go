//go:build failpoint

package php

import (
	"context"
	"errors"
	"testing"

	"github.com/web-casa/llstack-panel/internal/failpoint"
)

func TestSwitchVersionFailpointsPreserveRuntimeAndAllowRetry(t *testing.T) {
	for _, fpName := range []string{"php.switch.lsphp_apply", "php.switch.vhost_apply"} {
		t.Run(fpName, func(t *testing.T) {
			failpoint.Reset()
			t.Cleanup(failpoint.Reset)

			svc, _, _, fv := testService(t)
			ctx := context.Background()

			failpoint.EnableOnceError(fpName, errors.New("injected-"+fpName))
			if err := svc.SwitchVersion(ctx, "site001", "8.3"); err == nil {
				t.Fatalf("expected error from failpoint %s", fpName)
			}
			if len(fv.applied) != 0 {
				t.Fatalf("vhost should not have been applied on %s failure: %+v", fpName, fv.applied)
			}

			// Subsequent retry converges cleanly to 8.3.
			if err := svc.SwitchVersion(ctx, "site001", "8.3"); err != nil {
				t.Fatalf("retry after %s failed: %v", fpName, err)
			}
			if len(fv.applied) != 1 || fv.applied[0].PHPVersion != "8.3" {
				t.Fatalf("expected converged vhost PHP 8.3, got %+v", fv.applied)
			}
		})
	}
}
