//go:build failpoint

package site

import (
	"context"
	"errors"
	"testing"

	"github.com/web-casa/llstack-panel/internal/failpoint"
)

func TestCreateFailpointsAllSevenStagesCompensateCleanly(t *testing.T) {
	stages := []string{
		"site.create.user_create",
		"site.create.site_prepare",
		"site.create.cgroup_limits",
		"site.create.quota_set",
		"site.create.lsphp_apply",
		"site.create.vhost_apply",
		"site.create.db_activate",
	}

	for _, fpName := range stages {
		t.Run(fpName, func(t *testing.T) {
			failpoint.Reset()
			t.Cleanup(failpoint.Reset)

			m, st, fp, fv := testManager(t)
			ctx := context.Background()

			// Pre-existing healthy sibling site MUST remain completely unaffected.
			sibID, err := m.Create(ctx, CreateRequest{Domain: "sibling.example.test", PHPVersion: "8.3"})
			if err != nil {
				t.Fatalf("create sibling: %v", err)
			}

			failpoint.EnableOnceError(fpName, errors.New("injected-"+fpName))
			_, err = m.Create(ctx, CreateRequest{Domain: "victim.example.test", PHPVersion: "8.3"})
			if err == nil {
				t.Fatalf("expected error from failpoint %s", fpName)
			}

			// Verify zero orphan Linux users or vhosts left behind for victim!
			if len(fp.users) != 1 || !fp.users["www-"+sibID] {
				t.Fatalf("orphan linux users detected after %s: %+v", fpName, fp.users)
			}
			if len(fv.applied) != 1 || !fv.applied[sibID] {
				t.Fatalf("orphan or broken vhosts detected after %s: %+v", fpName, fv.applied)
			}

			// Immediate retry with the SAME domain MUST succeed (failed reservations released cleanly).
			retryID, err := m.Create(ctx, CreateRequest{Domain: "victim.example.test", PHPVersion: "8.3"})
			if err != nil {
				t.Fatalf("retry after %s failed: %v", fpName, err)
			}
			got, err := st.GetSite(ctx, retryID)
			if err != nil || got == nil || got.Status != "active" {
				t.Fatalf("retried site not active: %+v err=%v", got, err)
			}
		})
	}
}
