package store

import (
	"context"
	"testing"
)

func TestSiteProxyMigration0037AndCRUD(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)

	for _, id := range []string{"site001", "site002"} {
		if err := st.InsertSite(ctx, Site{
			ID: id, Name: id + ".example.com", LinuxUser: "www-" + id,
			HomeDir: "/srv/llstack/sites/" + id + "/home", Status: "active",
			AppType: "php", FeatureFlags: `{}`, Limits: `{}`,
		}); err != nil {
			t.Fatalf("InsertSite %s: %v", id, err)
		}
	}

	// Verify legacy-style insert (omitting new v3 columns) picks up safe schema defaults.
	if _, err := st.db.ExecContext(ctx,
		`INSERT INTO site_proxies (site_id, name, path_prefix, upstream_addr) VALUES ('site001', 'legacy_api', '/legacy', '127.0.0.1:3000')`); err != nil {
		t.Fatalf("legacy insert: %v", err)
	}
	legacyList, err := st.ListSiteProxies(ctx, "site001")
	if err != nil || len(legacyList) != 1 {
		t.Fatalf("ListSiteProxies legacy: len=%d err=%v", len(legacyList), err)
	}
	leg := legacyList[0]
	if leg.Profile != "custom" || leg.Streaming || leg.InitTimeout != 60 || leg.StripPrefix || leg.BackendsJSON != "[]" || leg.ExtraHeadersJSON != "{}" || !leg.Enabled {
		t.Fatalf("unexpected legacy defaults: %+v", leg)
	}

	// InsertSiteProxy fills empty Profile/InitTimeout/BackendsJSON defaults.
	defID, err := st.InsertSiteProxy(ctx, SiteProxy{
		SiteID:       "site001",
		Name:         "default_api",
		PathPrefix:   "/def",
		UpstreamAddr: "127.0.0.1:3001",
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("InsertSiteProxy defaults: %v", err)
	}
	gotDef, err := st.GetSiteProxy(ctx, "site001", defID)
	if err != nil || gotDef == nil {
		t.Fatalf("GetSiteProxy defaults: got=%+v err=%v", gotDef, err)
	}
	if gotDef.Profile != "custom" || gotDef.InitTimeout != 60 || gotDef.BackendsJSON != "[]" || gotDef.ExtraHeadersJSON != "{}" || gotDef.Streaming || gotDef.StripPrefix {
		t.Fatalf("unexpected InsertSiteProxy defaults: %+v", gotDef)
	}

	// Cross-tenant GetSiteProxy must return nil, nil.
	if cross, err := st.GetSiteProxy(ctx, "site002", defID); err != nil || cross != nil {
		t.Fatalf("cross-tenant GetSiteProxy expected nil, nil; got=%+v err=%v", cross, err)
	}

	// Full read/write round-trip for AI streaming & multi-backend LB fields.
	backends := `[{"addr":"127.0.0.1:8001","weight":2,"enabled":true},{"addr":"127.0.0.1:8002","weight":1,"enabled":true}]`
	aiID, err := st.InsertSiteProxy(ctx, SiteProxy{
		SiteID:           "site001",
		Name:             "ai_lb",
		PathPrefix:       "/v1",
		UpstreamAddr:     "127.0.0.1:8001",
		WebSocket:        true,
		ExtraHeadersJSON: `{"X-Mode":"stream"}`,
		Profile:          "ai-chat",
		Streaming:        true,
		InitTimeout:      300,
		StripPrefix:      true,
		BackendsJSON:     backends,
		Enabled:          true,
	})
	if err != nil {
		t.Fatalf("InsertSiteProxy ai_lb: %v", err)
	}
	gotAI, err := st.GetSiteProxy(ctx, "site001", aiID)
	if err != nil || gotAI == nil {
		t.Fatalf("GetSiteProxy ai_lb: got=%+v err=%v", gotAI, err)
	}
	if gotAI.Profile != "ai-chat" || !gotAI.Streaming || gotAI.InitTimeout != 300 || !gotAI.StripPrefix || gotAI.BackendsJSON != backends || !gotAI.WebSocket {
		t.Fatalf("unexpected ai_lb fields: %+v", gotAI)
	}

	// UpdateSiteProxy updates all 5 new columns.
	gotAI.Profile = "mcp"
	gotAI.Streaming = false
	gotAI.InitTimeout = 180
	gotAI.StripPrefix = false
	gotAI.BackendsJSON = `[{"addr":"127.0.0.1:9001","weight":1,"enabled":true}]`
	ok, err := st.UpdateSiteProxy(ctx, *gotAI)
	if err != nil || !ok {
		t.Fatalf("UpdateSiteProxy: ok=%v err=%v", ok, err)
	}
	updated, err := st.GetSiteProxy(ctx, "site001", aiID)
	if err != nil || updated == nil {
		t.Fatalf("GetSiteProxy after update: got=%+v err=%v", updated, err)
	}
	if updated.Profile != "mcp" || updated.Streaming || updated.InitTimeout != 180 || updated.StripPrefix || updated.BackendsJSON != gotAI.BackendsJSON {
		t.Fatalf("unexpected updated ai_lb fields: %+v", updated)
	}

	// DeleteSiteProxy honors tenant scoping.
	if delOK, err := st.DeleteSiteProxy(ctx, "site002", aiID); err != nil || delOK {
		t.Fatalf("cross-tenant DeleteSiteProxy should fail: ok=%v err=%v", delOK, err)
	}
	if delOK, err := st.DeleteSiteProxy(ctx, "site001", aiID); err != nil || !delOK {
		t.Fatalf("owner DeleteSiteProxy failed: ok=%v err=%v", delOK, err)
	}
	if gone, err := st.GetSiteProxy(ctx, "site001", aiID); err != nil || gone != nil {
		t.Fatalf("expected deleted proxy to be nil, got=%+v err=%v", gone, err)
	}
}
