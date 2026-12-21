package mcp

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/ols"
	"github.com/web-casa/llstack-panel/internal/site"
	"github.com/web-casa/llstack-panel/internal/store"
	"github.com/web-casa/llstack-panel/skills"
)

type toolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	AdminOnly   bool           `json:"-"`
	WriteOp     bool           `json:"-"`
}

func objSchema(props map[string]any, required ...string) map[string]any {
	s := map[string]any{
		"type":       "object",
		"properties": props,
	}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func strProp(desc string) map[string]any  { return map[string]any{"type": "string", "description": desc} }
func boolProp(desc string) map[string]any { return map[string]any{"type": "boolean", "description": desc} }
func intProp(desc string) map[string]any  { return map[string]any{"type": "integer", "description": desc} }

var catalog = []toolDef{
	// Group 1: System & Governance (Read)
	{Name: "get_system_status", Description: "Return LLStack panel version, site counts, and MCP status.", InputSchema: objSchema(map[string]any{})},
	{Name: "get_advisor_report", Description: "Evaluate LLStack Advisor 0-100 security & reliability scorecard (admin only).", InputSchema: objSchema(map[string]any{}), AdminOnly: true},
	{Name: "list_drift_events", Description: "List open host configuration drift findings (admin only).", InputSchema: objSchema(map[string]any{}), AdminOnly: true},
	{Name: "verify_audit_chain", Description: "Verify the tamper-evident Ed25519 audit log hash chain (admin only).", InputSchema: objSchema(map[string]any{}), AdminOnly: true},
	{Name: "list_jobs", Description: "List recent durable background jobs (admin only).", InputSchema: objSchema(map[string]any{"limit": intProp("Max rows (1..100)")}), AdminOnly: true},
	{Name: "list_service_plans", Description: "List multi-tenant resource service plans (admin only).", InputSchema: objSchema(map[string]any{}), AdminOnly: true},
	{Name: "litehttpd_capabilities", Description: "Probe LiteHTTPD v3.4.1 runtime capabilities, SHM feature flags, worker identity, and coexistence checks (admin only).", InputSchema: objSchema(map[string]any{}), AdminOnly: true},
	{Name: "litehttpd_ols_audit", Description: "Run read-only LiteHTTPD OLS configuration audit, optionally scoped to active WordPress site IDs (admin only).", InputSchema: objSchema(map[string]any{"wp_site_ids": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional list of WordPress site IDs (max 64); omitted auto-collects active WordPress sites"}}), AdminOnly: true},
	{Name: "litehttpd_telemetry", Description: "Read LiteHTTPD v3.4.1 runtime .rtreport and SHM telemetry counters (admin only).", InputSchema: objSchema(map[string]any{}), AdminOnly: true},

	// Group 2: Sites & Hosting (Read)
	{Name: "list_sites", Description: "List sites accessible to the authenticated PAT owner.", InputSchema: objSchema(map[string]any{})},
	{Name: "get_site_detail", Description: "Get full metadata, runtime, doc_root_rel, and maintenance status for a site.", InputSchema: objSchema(map[string]any{"site_id": strProp("Site identifier")}, "site_id")},
	{Name: "list_site_domains", Description: "List primary and alias domains bound to a site.", InputSchema: objSchema(map[string]any{"site_id": strProp("Site identifier")}, "site_id")},
	{Name: "get_site_hosting", Description: "Get document root, maintenance mode, and force HTTPS state for a site.", InputSchema: objSchema(map[string]any{"site_id": strProp("Site identifier")}, "site_id")},
	{Name: "list_site_redirects", Description: "List HTTP 301/302 redirect rules for a site.", InputSchema: objSchema(map[string]any{"site_id": strProp("Site identifier")}, "site_id")},
	{Name: "list_site_proxies", Description: "List local loopback reverse proxy rules for a site.", InputSchema: objSchema(map[string]any{"site_id": strProp("Site identifier")}, "site_id")},

	// Group 3: Databases, Backups & SSL (Read)
	{Name: "list_site_databases", Description: "List MariaDB/MySQL/PostgreSQL databases belonging to a site.", InputSchema: objSchema(map[string]any{"site_id": strProp("Site identifier")}, "site_id")},
	{Name: "list_site_backups", Description: "List encrypted signed backup archives for a site.", InputSchema: objSchema(map[string]any{"site_id": strProp("Site identifier")}, "site_id")},
	{Name: "list_backup_rehearsals", Description: "List L1/L2 backup restore rehearsal proof records for a site.", InputSchema: objSchema(map[string]any{"site_id": strProp("Site identifier")}, "site_id")},
	{Name: "get_ssl_status", Description: "Inspect active TLS certificate status for a site.", InputSchema: objSchema(map[string]any{"site_id": strProp("Site identifier")}, "site_id")},
	{Name: "ssl_dns_precheck", Description: "Resolve live DNS A/AAAA records for all domains on a site before ACME issuance.", InputSchema: objSchema(map[string]any{"site_id": strProp("Site identifier")}, "site_id")},

	// Group 4: Mutating Tools (Write — Two-Phase Propose-then-Confirm)
	{Name: "create_site", Description: "[Propose] Propose provisioning a new isolated site (requires confirm_action).", InputSchema: objSchema(map[string]any{"domain": strProp("FQDN"), "app_type": strProp("php|nodejs|static"), "php_version": strProp("e.g. 8.5")}, "domain"), WriteOp: true},
	{Name: "add_site_domain", Description: "[Propose] Propose adding an alias domain to a site (requires confirm_action).", InputSchema: objSchema(map[string]any{"site_id": strProp("Site identifier"), "domain": strProp("Alias FQDN")}, "site_id", "domain"), WriteOp: true},
	{Name: "update_site_hosting", Description: "[Propose] Propose updating doc_root_rel, maintenance_mode, or force_https (requires confirm_action).", InputSchema: objSchema(map[string]any{"site_id": strProp("Site identifier"), "doc_root_rel": strProp("Relative doc root"), "maintenance_mode": boolProp("Enable 503 maintenance"), "force_https": boolProp("Force HTTPS redirect")}, "site_id"), WriteOp: true},
	{Name: "toggle_site_suspension", Description: "[Propose] Propose suspending or resuming a site (admin only; requires confirm_action).", InputSchema: objSchema(map[string]any{"site_id": strProp("Site identifier"), "suspend": boolProp("true=suspend, false=resume")}, "site_id", "suspend"), AdminOnly: true, WriteOp: true},
	{Name: "create_site_redirect", Description: "[Propose] Propose adding a 301/302 redirect rule (requires confirm_action).", InputSchema: objSchema(map[string]any{"site_id": strProp("Site identifier"), "source_path": strProp("/old"), "target_url": strProp("https://... or /new"), "status_code": intProp("301 or 302")}, "site_id", "source_path", "target_url"), WriteOp: true},
	{Name: "create_site_proxy", Description: "[Propose] Propose adding a loopback reverse proxy rule (admin only; requires confirm_action).", InputSchema: objSchema(map[string]any{"site_id": strProp("Site identifier"), "name": strProp("Proxy name"), "path_prefix": strProp("/api"), "upstream_addr": strProp("127.0.0.1:4000"), "websocket": boolProp("Enable WS")}, "site_id", "name", "path_prefix", "upstream_addr"), AdminOnly: true, WriteOp: true},
	{Name: "purge_lscache", Description: "[Propose] Propose purging origin LiteHTTPD LSCache for a site (requires confirm_action).", InputSchema: objSchema(map[string]any{"site_id": strProp("Site identifier")}, "site_id"), WriteOp: true},
	{Name: "apply_advisor_fix", Description: "[Propose] Propose applying a safe Advisor remediation (admin only; requires confirm_action).", InputSchema: objSchema(map[string]any{"action": strProp("enable_force_https")}, "action"), AdminOnly: true, WriteOp: true},
	{Name: "confirm_action", Description: "Atomically claim and execute a pending proposal_token returned by a write tool.", InputSchema: objSchema(map[string]any{"proposal_token": strProp("Token from proposal"), "tool": strProp("Original tool name"), "args_sha256": strProp("args_sha256 from proposal")}, "proposal_token", "tool", "args_sha256"), WriteOp: true},
}

func (s *Server) visibleTools(p *authPrincipal) []toolDef {
	canWrite := store.HasScope(p.Scopes, "mcp:write")
	out := make([]toolDef, 0, len(catalog))
	for _, t := range catalog {
		if t.AdminOnly && !p.IsAdmin {
			continue
		}
		if t.WriteOp && !canWrite {
			continue
		}
		out = append(out, t)
	}
	return out
}

func toolContent(v any) map[string]any {
	b, _ := json.MarshalIndent(v, "", "  ")
	return map[string]any{
		"content": []map[string]any{
			{"type": "text", "text": string(b)},
		},
	}
}

func (s *Server) handleToolCall(ctx context.Context, p *authPrincipal, rawParams json.RawMessage) (any, *rpcError) {
	var call struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(rawParams, &call); err != nil || call.Name == "" {
		return nil, &rpcError{Code: -32602, Message: "invalid tools/call params"}
	}
	if len(call.Arguments) == 0 {
		call.Arguments = json.RawMessage(`{}`)
	}

	switch call.Name {
	// --- READ TOOLS ---
	case "get_system_status":
		uid := p.User.ID
		if p.IsAdmin {
			uid = 0
		}
		sites, _ := s.deps.Store.ListSitesByUserID(ctx, uid)
		return toolContent(map[string]any{
			"version":          s.deps.Version,
			"protocol_version": ProtocolVersion,
			"sites_count":      len(sites),
			"mcp_allow_write":  s.AllowWrite(ctx),
			"user":             p.User.Username,
			"role":             p.Role,
		}), nil

	case "get_advisor_report":
		if !p.IsAdmin {
			return nil, &rpcError{Code: -32003, Message: "admin privileges required"}
		}
		rep, err := s.evalAdvisor(ctx)
		if err != nil {
			return nil, &rpcError{Code: -32000, Message: err.Error()}
		}
		return toolContent(rep), nil

	case "list_drift_events":
		if !p.IsAdmin {
			return nil, &rpcError{Code: -32003, Message: "admin privileges required"}
		}
		evs, err := s.deps.Store.ListOpenDriftEvents(ctx)
		if err != nil {
			return nil, &rpcError{Code: -32000, Message: err.Error()}
		}
		return toolContent(evs), nil

	case "verify_audit_chain":
		if !p.IsAdmin {
			return nil, &rpcError{Code: -32003, Message: "admin privileges required"}
		}
		if s.deps.Audit == nil {
			return nil, &rpcError{Code: -32000, Message: "audit service unavailable"}
		}
		rep, err := s.deps.Audit.VerifyChain(ctx)
		if err != nil {
			return nil, &rpcError{Code: -32000, Message: err.Error()}
		}
		return toolContent(rep), nil

	case "list_jobs":
		if !p.IsAdmin {
			return nil, &rpcError{Code: -32003, Message: "admin privileges required"}
		}
		var a struct{ Limit int `json:"limit"` }
		_ = json.Unmarshal(call.Arguments, &a)
		if a.Limit <= 0 || a.Limit > 100 {
			a.Limit = 30
		}
		jobs, err := s.deps.Store.ListJobs(ctx, a.Limit)
		if err != nil {
			return nil, &rpcError{Code: -32000, Message: err.Error()}
		}
		return toolContent(jobs), nil

	case "list_service_plans":
		if !p.IsAdmin {
			return nil, &rpcError{Code: -32003, Message: "admin privileges required"}
		}
		plans, err := s.deps.Store.ListServicePlans(ctx)
		if err != nil {
			return nil, &rpcError{Code: -32000, Message: err.Error()}
		}
		return toolContent(plans), nil

	case "litehttpd_capabilities":
		if !p.IsAdmin {
			return nil, &rpcError{Code: -32003, Message: "admin privileges required"}
		}
		if s.deps.Priv == nil {
			return nil, &rpcError{Code: -32000, Message: "privileged helper unavailable"}
		}
		res, err := s.deps.Priv.Call(ctx, "litehttpd.capabilities", map[string]any{})
		if err != nil {
			return nil, &rpcError{Code: -32000, Message: err.Error()}
		}
		return toolContent(res), nil

	case "litehttpd_telemetry":
		if !p.IsAdmin {
			return nil, &rpcError{Code: -32003, Message: "admin privileges required"}
		}
		if s.deps.Priv == nil {
			return nil, &rpcError{Code: -32000, Message: "privileged helper unavailable"}
		}
		res, err := s.deps.Priv.Call(ctx, "litehttpd.telemetry", map[string]any{})
		if err != nil {
			return nil, &rpcError{Code: -32000, Message: err.Error()}
		}
		return toolContent(res), nil

	case "litehttpd_ols_audit":
		if !p.IsAdmin {
			return nil, &rpcError{Code: -32003, Message: "admin privileges required"}
		}
		if s.deps.Priv == nil {
			return nil, &rpcError{Code: -32000, Message: "privileged helper unavailable"}
		}
		var a struct {
			WPSiteIDs []string `json:"wp_site_ids"`
		}
		if err := json.Unmarshal(call.Arguments, &a); err != nil {
			return nil, &rpcError{Code: -32602, Message: "invalid arguments"}
		}
		cleaned := make([]string, 0, len(a.WPSiteIDs))
		seen := make(map[string]bool, len(a.WPSiteIDs))
		for _, raw := range a.WPSiteIDs {
			id := strings.TrimSpace(raw)
			if id == "" {
				continue
			}
			if !reMCPSiteID.MatchString(id) {
				return nil, &rpcError{Code: -32602, Message: fmt.Sprintf("invalid wp_site_id %q", id)}
			}
			if !seen[id] {
				seen[id] = true
				cleaned = append(cleaned, id)
			}
		}
		if len(cleaned) > 64 {
			return nil, &rpcError{Code: -32602, Message: "at most 64 wp_site_ids allowed"}
		}
		if len(cleaned) == 0 && s.deps.Store != nil {
			sites, err := s.deps.Store.ListSites(ctx)
			if err != nil {
				return nil, &rpcError{Code: -32000, Message: err.Error()}
			}
			active := make(map[string]bool, len(sites))
			for _, st := range sites {
				if st.Status != "active" {
					continue
				}
				active[st.ID] = true
				if strings.EqualFold(st.AppType, "wordpress") && !seen[st.ID] && len(cleaned) < 64 {
					seen[st.ID] = true
					cleaned = append(cleaned, st.ID)
				}
			}
			if len(cleaned) < 64 {
				if wps, err := s.deps.Store.ListWPInstances(ctx); err == nil {
					for _, wp := range wps {
						if !active[wp.SiteID] || seen[wp.SiteID] {
							continue
						}
						seen[wp.SiteID] = true
						cleaned = append(cleaned, wp.SiteID)
						if len(cleaned) >= 64 {
							break
						}
					}
				}
			}
		}
		args := map[string]any{}
		if len(cleaned) > 0 {
			args["wp_site_ids"] = cleaned
		}
		res, err := s.deps.Priv.Call(ctx, "litehttpd.ols_audit", args)
		if err != nil {
			return nil, &rpcError{Code: -32000, Message: err.Error()}
		}
		return toolContent(res), nil

	case "list_sites":
		uid := p.User.ID
		if p.IsAdmin {
			uid = 0
		}
		sites, err := s.deps.Store.ListSitesByUserID(ctx, uid)
		if err != nil {
			return nil, &rpcError{Code: -32000, Message: err.Error()}
		}
		return toolContent(sites), nil

	case "get_site_detail":
		var a struct{ SiteID string `json:"site_id"` }
		if err := json.Unmarshal(call.Arguments, &a); err != nil || a.SiteID == "" {
			return nil, &rpcError{Code: -32602, Message: "site_id is required"}
		}
		st, err := s.canAccessSite(ctx, p, a.SiteID)
		if err != nil {
			return nil, &rpcError{Code: -32003, Message: err.Error()}
		}
		return toolContent(st), nil

	case "list_site_domains":
		var a struct{ SiteID string `json:"site_id"` }
		if err := json.Unmarshal(call.Arguments, &a); err != nil || a.SiteID == "" {
			return nil, &rpcError{Code: -32602, Message: "site_id is required"}
		}
		if _, err := s.canAccessSite(ctx, p, a.SiteID); err != nil {
			return nil, &rpcError{Code: -32003, Message: err.Error()}
		}
		list, err := s.deps.Store.ListDomainsBySite(ctx, a.SiteID)
		if err != nil {
			return nil, &rpcError{Code: -32000, Message: err.Error()}
		}
		return toolContent(list), nil

	case "get_site_hosting":
		var a struct{ SiteID string `json:"site_id"` }
		if err := json.Unmarshal(call.Arguments, &a); err != nil || a.SiteID == "" {
			return nil, &rpcError{Code: -32602, Message: "site_id is required"}
		}
		st, err := s.canAccessSite(ctx, p, a.SiteID)
		if err != nil {
			return nil, &rpcError{Code: -32003, Message: err.Error()}
		}
		return toolContent(map[string]any{
			"site_id":          st.ID,
			"status":           st.Status,
			"doc_root_rel":     st.DocRootRel,
			"maintenance_mode": st.MaintenanceMode,
		}), nil

	case "list_site_redirects":
		var a struct{ SiteID string `json:"site_id"` }
		if err := json.Unmarshal(call.Arguments, &a); err != nil || a.SiteID == "" {
			return nil, &rpcError{Code: -32602, Message: "site_id is required"}
		}
		if _, err := s.canAccessSite(ctx, p, a.SiteID); err != nil {
			return nil, &rpcError{Code: -32003, Message: err.Error()}
		}
		list, err := s.deps.Store.ListSiteRedirects(ctx, a.SiteID)
		if err != nil {
			return nil, &rpcError{Code: -32000, Message: err.Error()}
		}
		return toolContent(list), nil

	case "list_site_proxies":
		var a struct{ SiteID string `json:"site_id"` }
		if err := json.Unmarshal(call.Arguments, &a); err != nil || a.SiteID == "" {
			return nil, &rpcError{Code: -32602, Message: "site_id is required"}
		}
		if _, err := s.canAccessSite(ctx, p, a.SiteID); err != nil {
			return nil, &rpcError{Code: -32003, Message: err.Error()}
		}
		list, err := s.deps.Store.ListSiteProxies(ctx, a.SiteID)
		if err != nil {
			return nil, &rpcError{Code: -32000, Message: err.Error()}
		}
		return toolContent(list), nil

	case "list_site_databases":
		var a struct{ SiteID string `json:"site_id"` }
		if err := json.Unmarshal(call.Arguments, &a); err != nil || a.SiteID == "" {
			return nil, &rpcError{Code: -32602, Message: "site_id is required"}
		}
		if _, err := s.canAccessSite(ctx, p, a.SiteID); err != nil {
			return nil, &rpcError{Code: -32003, Message: err.Error()}
		}
		list, err := s.deps.Store.ListDatabasesBySite(ctx, a.SiteID)
		if err != nil {
			return nil, &rpcError{Code: -32000, Message: err.Error()}
		}
		return toolContent(list), nil

	case "list_site_backups":
		var a struct{ SiteID string `json:"site_id"` }
		if err := json.Unmarshal(call.Arguments, &a); err != nil || a.SiteID == "" {
			return nil, &rpcError{Code: -32602, Message: "site_id is required"}
		}
		if _, err := s.canAccessSite(ctx, p, a.SiteID); err != nil {
			return nil, &rpcError{Code: -32003, Message: err.Error()}
		}
		list, err := s.deps.Store.ListBackupsBySite(ctx, a.SiteID)
		if err != nil {
			return nil, &rpcError{Code: -32000, Message: err.Error()}
		}
		return toolContent(list), nil

	case "list_backup_rehearsals":
		var a struct{ SiteID string `json:"site_id"` }
		if err := json.Unmarshal(call.Arguments, &a); err != nil || a.SiteID == "" {
			return nil, &rpcError{Code: -32602, Message: "site_id is required"}
		}
		if _, err := s.canAccessSite(ctx, p, a.SiteID); err != nil {
			return nil, &rpcError{Code: -32003, Message: err.Error()}
		}
		list, err := s.deps.Store.ListBackupRehearsals(ctx, a.SiteID, 20)
		if err != nil {
			return nil, &rpcError{Code: -32000, Message: err.Error()}
		}
		return toolContent(list), nil

	case "get_ssl_status":
		var a struct{ SiteID string `json:"site_id"` }
		if err := json.Unmarshal(call.Arguments, &a); err != nil || a.SiteID == "" {
			return nil, &rpcError{Code: -32602, Message: "site_id is required"}
		}
		if _, err := s.canAccessSite(ctx, p, a.SiteID); err != nil {
			return nil, &rpcError{Code: -32003, Message: err.Error()}
		}
		doms, _ := s.deps.Store.ListDomainsBySite(ctx, a.SiteID)
		enabled := false
		mainDom := ""
		for _, d := range doms {
			if d.Kind == "main" {
				mainDom = d.Domain
				enabled = d.SSLenabled == 1
			}
		}
		return toolContent(map[string]any{"site_id": a.SiteID, "domain": mainDom, "ssl_enabled": enabled}), nil

	case "ssl_dns_precheck":
		var a struct{ SiteID string `json:"site_id"` }
		if err := json.Unmarshal(call.Arguments, &a); err != nil || a.SiteID == "" {
			return nil, &rpcError{Code: -32602, Message: "site_id is required"}
		}
		if _, err := s.canAccessSite(ctx, p, a.SiteID); err != nil {
			return nil, &rpcError{Code: -32003, Message: err.Error()}
		}
		doms, _ := s.deps.Store.ListDomainsBySite(ctx, a.SiteID)
		dCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		out := make([]map[string]any, 0, len(doms))
		for _, d := range doms {
			ips, err := net.DefaultResolver.LookupHost(dCtx, d.Domain)
			out = append(out, map[string]any{"domain": d.Domain, "resolved": err == nil && len(ips) > 0, "ips": ips})
		}
		return toolContent(out), nil

	// --- WRITE TOOLS (PHASE 1: PROPOSE) ---
	case "create_site":
		var a struct {
			Domain     string `json:"domain"`
			AppType    string `json:"app_type"`
			PHPVersion string `json:"php_version"`
		}
		if err := json.Unmarshal(call.Arguments, &a); err != nil {
			return nil, &rpcError{Code: -32602, Message: "invalid arguments"}
		}
		a.Domain = strings.ToLower(strings.TrimSpace(a.Domain))
		if err := ols.ValidateDomain(a.Domain); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		if err := s.checkDomainAvailableForSite(ctx, a.Domain); err != nil {
			return nil, &rpcError{Code: -32003, Message: err.Error()}
		}
		if a.AppType == "" {
			a.AppType = "php"
		}
		if a.AppType != "php" && a.AppType != "static" && a.AppType != "nodejs" {
			return nil, &rpcError{Code: -32602, Message: "app_type must be php, static, or nodejs"}
		}
		if a.PHPVersion == "" {
			a.PHPVersion = "8.5"
		}
		if !p.IsAdmin {
			reqCheck := site.CreateRequest{Domain: a.Domain, AppType: a.AppType, PHPVersion: a.PHPVersion, UserID: p.User.ID}
			if err := site.EnforcePlanForSiteCreate(ctx, s.deps.Store, p.User, &reqCheck); err != nil {
				return nil, &rpcError{Code: -32003, Message: err.Error()}
			}
		}
		prop, err := s.createProposal(ctx, p, call.Name, a, fmt.Sprintf("Provision isolated %s site %s (PHP %s)", a.AppType, a.Domain, a.PHPVersion))
		if err != nil {
			return nil, &rpcError{Code: -32003, Message: err.Error()}
		}
		return toolContent(prop), nil

	case "add_site_domain":
		var a struct {
			SiteID string `json:"site_id"`
			Domain string `json:"domain"`
		}
		if err := json.Unmarshal(call.Arguments, &a); err != nil {
			return nil, &rpcError{Code: -32602, Message: "invalid arguments"}
		}
		if _, err := s.canAccessSite(ctx, p, a.SiteID); err != nil {
			return nil, &rpcError{Code: -32003, Message: err.Error()}
		}
		a.Domain = strings.ToLower(strings.TrimSpace(a.Domain))
		if err := ols.ValidateDomain(a.Domain); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		if err := s.checkDomainAvailableForSite(ctx, a.Domain); err != nil {
			return nil, &rpcError{Code: -32003, Message: err.Error()}
		}
		prop, err := s.createProposal(ctx, p, call.Name, a, fmt.Sprintf("Add alias domain %s to site %s and reconcile vhost", a.Domain, a.SiteID))
		if err != nil {
			return nil, &rpcError{Code: -32003, Message: err.Error()}
		}
		return toolContent(prop), nil

	case "update_site_hosting":
		var a struct {
			SiteID          string `json:"site_id"`
			DocRootRel      string `json:"doc_root_rel"`
			MaintenanceMode bool   `json:"maintenance_mode"`
			ForceHTTPS      *bool  `json:"force_https,omitempty"`
		}
		if err := json.Unmarshal(call.Arguments, &a); err != nil {
			return nil, &rpcError{Code: -32602, Message: "invalid arguments"}
		}
		if _, err := s.canAccessSite(ctx, p, a.SiteID); err != nil {
			return nil, &rpcError{Code: -32003, Message: err.Error()}
		}
		a.DocRootRel = strings.Trim(strings.TrimSpace(a.DocRootRel), "/")
		if err := ols.ValidateDocRootRel(a.DocRootRel); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		prop, err := s.createProposal(ctx, p, call.Name, a, fmt.Sprintf("Update site %s hosting (doc_root_rel=%q, maintenance=%v)", a.SiteID, a.DocRootRel, a.MaintenanceMode))
		if err != nil {
			return nil, &rpcError{Code: -32003, Message: err.Error()}
		}
		return toolContent(prop), nil

	case "toggle_site_suspension":
		if !p.IsAdmin {
			return nil, &rpcError{Code: -32003, Message: "admin privileges required to suspend or resume a site"}
		}
		var a struct {
			SiteID  string `json:"site_id"`
			Suspend bool   `json:"suspend"`
		}
		if err := json.Unmarshal(call.Arguments, &a); err != nil {
			return nil, &rpcError{Code: -32602, Message: "invalid arguments"}
		}
		st, err := s.canAccessSite(ctx, p, a.SiteID)
		if err != nil {
			return nil, &rpcError{Code: -32003, Message: err.Error()}
		}
		if st.Status != "active" && st.Status != "suspended" {
			return nil, &rpcError{Code: -32602, Message: "cannot toggle suspension on site in status " + st.Status}
		}
		verb := "Resume"
		if a.Suspend {
			verb = "Suspend"
		}
		prop, err := s.createProposal(ctx, p, call.Name, a, fmt.Sprintf("%s site %s", verb, a.SiteID))
		if err != nil {
			return nil, &rpcError{Code: -32003, Message: err.Error()}
		}
		return toolContent(prop), nil

	case "create_site_redirect":
		var a struct {
			SiteID     string `json:"site_id"`
			SourcePath string `json:"source_path"`
			TargetURL  string `json:"target_url"`
			StatusCode int    `json:"status_code"`
		}
		if err := json.Unmarshal(call.Arguments, &a); err != nil {
			return nil, &rpcError{Code: -32602, Message: "invalid arguments"}
		}
		if _, err := s.canAccessSite(ctx, p, a.SiteID); err != nil {
			return nil, &rpcError{Code: -32003, Message: err.Error()}
		}
		a.SourcePath = strings.TrimSpace(a.SourcePath)
		a.TargetURL = strings.TrimSpace(a.TargetURL)
		if a.StatusCode == 0 {
			a.StatusCode = 301
		}
		if err := validateMCPRedirect(a.SourcePath, a.TargetURL, a.StatusCode); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		prop, err := s.createProposal(ctx, p, call.Name, a, fmt.Sprintf("Add HTTP %d redirect %s -> %s on site %s", a.StatusCode, a.SourcePath, a.TargetURL, a.SiteID))
		if err != nil {
			return nil, &rpcError{Code: -32003, Message: err.Error()}
		}
		return toolContent(prop), nil

	case "create_site_proxy":
		if !p.IsAdmin {
			return nil, &rpcError{Code: -32003, Message: "admin privileges required for reverse proxy"}
		}
		var a struct {
			SiteID       string `json:"site_id"`
			Name         string `json:"name"`
			PathPrefix   string `json:"path_prefix"`
			UpstreamAddr string `json:"upstream_addr"`
			WebSocket    bool   `json:"websocket"`
		}
		if err := json.Unmarshal(call.Arguments, &a); err != nil {
			return nil, &rpcError{Code: -32602, Message: "invalid arguments"}
		}
		a.Name = strings.TrimSpace(a.Name)
		a.PathPrefix = strings.TrimSpace(a.PathPrefix)
		a.UpstreamAddr = strings.TrimSpace(a.UpstreamAddr)
		if _, err := s.canAccessSite(ctx, p, a.SiteID); err != nil {
			return nil, &rpcError{Code: -32003, Message: err.Error()}
		}
		if err := validateMCPProxy(a.Name, a.PathPrefix, a.UpstreamAddr); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		prop, err := s.createProposal(ctx, p, call.Name, a, fmt.Sprintf("Add loopback proxy %s (%s -> %s) on site %s", a.Name, a.PathPrefix, a.UpstreamAddr, a.SiteID))
		if err != nil {
			return nil, &rpcError{Code: -32003, Message: err.Error()}
		}
		return toolContent(prop), nil

	case "purge_lscache":
		var a struct{ SiteID string `json:"site_id"` }
		if err := json.Unmarshal(call.Arguments, &a); err != nil || a.SiteID == "" {
			return nil, &rpcError{Code: -32602, Message: "site_id is required"}
		}
		if _, err := s.canAccessSite(ctx, p, a.SiteID); err != nil {
			return nil, &rpcError{Code: -32003, Message: err.Error()}
		}
		prop, err := s.createProposal(ctx, p, call.Name, a, fmt.Sprintf("Purge LiteHTTPD origin LSCache for site %s", a.SiteID))
		if err != nil {
			return nil, &rpcError{Code: -32003, Message: err.Error()}
		}
		return toolContent(prop), nil

	case "apply_advisor_fix":
		if !p.IsAdmin {
			return nil, &rpcError{Code: -32003, Message: "admin privileges required"}
		}
		var a struct{ Action string `json:"action"` }
		if err := json.Unmarshal(call.Arguments, &a); err != nil || a.Action != "enable_force_https" {
			return nil, &rpcError{Code: -32602, Message: "unsupported advisor fix action"}
		}
		prop, err := s.createProposal(ctx, p, call.Name, a, "Apply Advisor fix: enable force HTTPS redirect on SSL-enabled sites")
		if err != nil {
			return nil, &rpcError{Code: -32003, Message: err.Error()}
		}
		return toolContent(prop), nil

	// --- PHASE 2: ATOMIC CONFIRM & EXECUTE ---
	case "confirm_action":
		return s.handleConfirmAction(ctx, p, call.Arguments)

	default:
		return nil, &rpcError{Code: -32601, Message: "unknown tool: " + call.Name}
	}
}

func (s *Server) handleConfirmAction(ctx context.Context, p *authPrincipal, rawArgs json.RawMessage) (any, *rpcError) {
	if !s.AllowWrite(ctx) {
		return nil, &rpcError{Code: -32003, Message: "MCP write tools are disabled by server policy"}
	}
	if !store.HasScope(p.Scopes, "mcp:write") {
		return nil, &rpcError{Code: -32003, Message: "PAT lacks mcp:write scope"}
	}
	var req struct {
		ProposalToken string `json:"proposal_token"`
		Tool          string `json:"tool"`
		ArgsSHA256    string `json:"args_sha256"`
	}
	if err := json.Unmarshal(rawArgs, &req); err != nil || req.ProposalToken == "" || req.Tool == "" || req.ArgsSHA256 == "" {
		return nil, &rpcError{Code: -32602, Message: "proposal_token, tool, and args_sha256 are required"}
	}

	// Hard Constraint #10: Atomic single-use SQL claim matching token + user_id + pat_id + tool + args_sha256 + pending + unexpired.
	prop, claimed, err := s.deps.Store.ClaimMCPProposal(ctx, req.ProposalToken, p.User.ID, p.PATID, req.Tool, req.ArgsSHA256, time.Now().UTC().Unix())
	if err != nil {
		return nil, &rpcError{Code: -32000, Message: err.Error()}
	}
	if !claimed || prop == nil {
		return nil, &rpcError{Code: -32003, Message: "proposal invalid, expired, already consumed, or owned by another user/PAT"}
	}

	// Execute ONLY stored normalized ArgsJSON and re-verify current RBAC + site ownership!
	execRes, execErr := s.executeClaimedProposal(ctx, p, prop)
	finalState := "executed"
	auditRes := "success"
	if execErr != nil {
		finalState = "failed"
		auditRes = "failed"
	}
	_ = s.deps.Store.FinalizeMCPProposal(ctx, prop.Token, finalState)

	if s.deps.Audit != nil {
		extra := map[string]any{"pat_id": p.PATID, "args_sha256": prop.ArgsSHA256, "summary": prop.Summary}
		if execErr != nil {
			extra["error"] = execErr.Error()
		}
		s.deps.Audit.Write(ctx, audit.Event{
			User:   p.User.Username,
			Action: "mcp.execute." + prop.Tool,
			Target: prop.Tool,
			Result: auditRes,
			Extra:  extra,
		})
	}

	if execErr != nil {
		return nil, &rpcError{Code: -32000, Message: "execution failed: " + execErr.Error()}
	}
	return toolContent(map[string]any{
		"status": "executed",
		"tool":   prop.Tool,
		"result": execRes,
	}), nil
}

func (s *Server) executeClaimedProposal(ctx context.Context, p *authPrincipal, prop *store.MCPProposal) (any, error) {
	switch prop.Tool {
	case "create_site":
		if s.deps.Sites == nil {
			return nil, errors.New("site manager not configured")
		}
		var a struct {
			Domain     string `json:"domain"`
			AppType    string `json:"app_type"`
			PHPVersion string `json:"php_version"`
		}
		if err := json.Unmarshal([]byte(prop.ArgsJSON), &a); err != nil {
			return nil, err
		}
		if err := s.checkDomainAvailableForSite(ctx, a.Domain); err != nil {
			return nil, err
		}
		req := site.CreateRequest{
			Domain:     a.Domain,
			AppType:    a.AppType,
			PHPVersion: a.PHPVersion,
		}
		if !p.IsAdmin {
			req.UserID = p.User.ID
			if err := site.EnforcePlanForSiteCreate(ctx, s.deps.Store, p.User, &req); err != nil {
				return nil, err
			}
		}
		id, err := s.deps.Sites.Create(ctx, req)
		if err != nil {
			return nil, err
		}
		return map[string]any{"site_id": id, "domain": a.Domain}, nil

	case "add_site_domain":
		var a struct {
			SiteID string `json:"site_id"`
			Domain string `json:"domain"`
		}
		if err := json.Unmarshal([]byte(prop.ArgsJSON), &a); err != nil {
			return nil, err
		}
		if _, err := s.canAccessSite(ctx, p, a.SiteID); err != nil {
			return nil, err
		}
		if err := s.checkDomainAvailableForSite(ctx, a.Domain); err != nil {
			return nil, err
		}
		unlock := s.siteLocks.Lock(a.SiteID)
		defer unlock()
		id, err := s.deps.Store.InsertDomain(ctx, store.Domain{SiteID: a.SiteID, Domain: a.Domain, Kind: "alias"})
		if err != nil {
			return nil, err
		}
		if s.deps.Sites != nil {
			if err := s.reconcileSiteVhostUnlocked(ctx, a.SiteID); err != nil {
				_, _ = s.deps.Store.DeleteDomainByID(ctx, a.SiteID, id)
				return nil, fmt.Errorf("vhost reconcile failed (rolled back): %w", err)
			}
		}
		return map[string]any{"domain_id": id, "site_id": a.SiteID, "domain": a.Domain}, nil

	case "update_site_hosting":
		var a struct {
			SiteID          string `json:"site_id"`
			DocRootRel      string `json:"doc_root_rel"`
			MaintenanceMode bool   `json:"maintenance_mode"`
			ForceHTTPS      *bool  `json:"force_https,omitempty"`
		}
		if err := json.Unmarshal([]byte(prop.ArgsJSON), &a); err != nil {
			return nil, err
		}
		unlock := s.siteLocks.Lock(a.SiteID)
		defer unlock()
		st, err := s.canAccessSite(ctx, p, a.SiteID)
		if err != nil {
			return nil, err
		}
		prevRel, prevMaint, prevFlags := st.DocRootRel, st.MaintenanceMode, st.FeatureFlags
		if err := s.deps.Store.UpdateSiteGovernance(ctx, a.SiteID, a.DocRootRel, a.MaintenanceMode); err != nil {
			return nil, err
		}
		if a.ForceHTTPS != nil {
			flags := map[string]any{}
			if st.FeatureFlags != "" {
				if err := json.Unmarshal([]byte(st.FeatureFlags), &flags); err != nil {
					return nil, fmt.Errorf("corrupted site feature_flags: %w", err)
				}
				if flags == nil {
					flags = map[string]any{}
				}
			}
			flags["tls_redirect"] = *a.ForceHTTPS
			raw, _ := json.Marshal(flags)
			_ = s.deps.Store.UpdateSiteFeatureFlags(ctx, a.SiteID, string(raw))
		}
		if s.deps.Sites != nil {
			if err := s.reconcileSiteVhostUnlocked(ctx, a.SiteID); err != nil {
				_ = s.deps.Store.UpdateSiteGovernance(ctx, a.SiteID, prevRel, prevMaint)
				if a.ForceHTTPS != nil {
					_ = s.deps.Store.UpdateSiteFeatureFlags(ctx, a.SiteID, prevFlags)
				}
				return nil, fmt.Errorf("vhost reconcile failed (rolled back): %w", err)
			}
		}
		return map[string]any{"site_id": a.SiteID, "doc_root_rel": a.DocRootRel, "maintenance_mode": a.MaintenanceMode}, nil

	case "toggle_site_suspension":
		if !p.IsAdmin {
			return nil, errors.New("admin privileges required to suspend or resume a site")
		}
		var a struct {
			SiteID  string `json:"site_id"`
			Suspend bool   `json:"suspend"`
		}
		if err := json.Unmarshal([]byte(prop.ArgsJSON), &a); err != nil {
			return nil, err
		}
		unlock := s.siteLocks.Lock(a.SiteID)
		defer unlock()
		st, err := s.canAccessSite(ctx, p, a.SiteID)
		if err != nil {
			return nil, err
		}
		if st.Status != "active" && st.Status != "suspended" {
			return nil, fmt.Errorf("cannot toggle suspension on site in status %q", st.Status)
		}
		prevStatus := st.Status
		next := "active"
		if a.Suspend {
			next = "suspended"
		}
		if err := s.deps.Store.SetSiteStatus(ctx, a.SiteID, next); err != nil {
			return nil, err
		}
		if s.deps.Sites != nil {
			if err := s.reconcileSiteVhostUnlocked(ctx, a.SiteID); err != nil {
				_ = s.deps.Store.SetSiteStatus(ctx, a.SiteID, prevStatus)
				return nil, fmt.Errorf("vhost reconcile failed (rolled back): %w", err)
			}
		}
		return map[string]any{"site_id": a.SiteID, "status": next}, nil

	case "create_site_redirect":
		var a struct {
			SiteID     string `json:"site_id"`
			SourcePath string `json:"source_path"`
			TargetURL  string `json:"target_url"`
			StatusCode int    `json:"status_code"`
		}
		if err := json.Unmarshal([]byte(prop.ArgsJSON), &a); err != nil {
			return nil, err
		}
		if _, err := s.canAccessSite(ctx, p, a.SiteID); err != nil {
			return nil, err
		}
		if err := validateMCPRedirect(a.SourcePath, a.TargetURL, a.StatusCode); err != nil {
			return nil, err
		}
		unlock := s.siteLocks.Lock(a.SiteID)
		defer unlock()
		id, err := s.deps.Store.InsertSiteRedirect(ctx, store.SiteRedirect{
			SiteID: a.SiteID, SourcePath: a.SourcePath, TargetURL: a.TargetURL, StatusCode: a.StatusCode, PreserveQuery: true, Enabled: true,
		})
		if err != nil {
			return nil, err
		}
		if s.deps.Sites != nil {
			if err := s.reconcileSiteVhostUnlocked(ctx, a.SiteID); err != nil {
				_, _ = s.deps.Store.DeleteSiteRedirect(ctx, a.SiteID, id)
				return nil, fmt.Errorf("vhost reconcile failed (rolled back): %w", err)
			}
		}
		return map[string]any{"redirect_id": id}, nil

	case "create_site_proxy":
		if !p.IsAdmin {
			return nil, errors.New("admin privileges required")
		}
		var a struct {
			SiteID       string `json:"site_id"`
			Name         string `json:"name"`
			PathPrefix   string `json:"path_prefix"`
			UpstreamAddr string `json:"upstream_addr"`
			WebSocket    bool   `json:"websocket"`
		}
		if err := json.Unmarshal([]byte(prop.ArgsJSON), &a); err != nil {
			return nil, err
		}
		if err := validateMCPProxy(a.Name, a.PathPrefix, a.UpstreamAddr); err != nil {
			return nil, err
		}
		unlock := s.siteLocks.Lock(a.SiteID)
		defer unlock()
		id, err := s.deps.Store.InsertSiteProxy(ctx, store.SiteProxy{
			SiteID: a.SiteID, Name: a.Name, PathPrefix: a.PathPrefix, UpstreamAddr: a.UpstreamAddr, WebSocket: a.WebSocket, Enabled: true,
		})
		if err != nil {
			return nil, err
		}
		if s.deps.Sites != nil {
			if err := s.reconcileSiteVhostUnlocked(ctx, a.SiteID); err != nil {
				_, _ = s.deps.Store.DeleteSiteProxy(ctx, a.SiteID, id)
				return nil, fmt.Errorf("vhost reconcile failed (rolled back): %w", err)
			}
		}
		return map[string]any{"proxy_id": id}, nil

	case "purge_lscache":
		var a struct{ SiteID string `json:"site_id"` }
		if err := json.Unmarshal([]byte(prop.ArgsJSON), &a); err != nil {
			return nil, err
		}
		if _, err := s.canAccessSite(ctx, p, a.SiteID); err != nil {
			return nil, err
		}
		if s.deps.Priv == nil {
			return nil, errors.New("privileged helper unavailable")
		}
		return s.deps.Priv.Call(ctx, "lscache.purge", map[string]any{"site": a.SiteID})

	case "apply_advisor_fix":
		if !p.IsAdmin {
			return nil, errors.New("admin privileges required")
		}
		sites, _ := s.deps.Store.ListSites(ctx)
		fixed := 0
		for _, st := range sites {
			if st.Status != "active" {
				continue
			}
			doms, _ := s.deps.Store.ListDomainsBySite(ctx, st.ID)
			for _, d := range doms {
				if d.Kind == "main" && d.SSLenabled == 1 {
					unlock := s.siteLocks.Lock(st.ID)
					cur, gErr := s.deps.Store.GetSite(ctx, st.ID)
					if gErr != nil || cur == nil {
						unlock()
						break
					}
					flags := map[string]any{}
					if cur.FeatureFlags != "" {
						if json.Unmarshal([]byte(cur.FeatureFlags), &flags) != nil || flags == nil {
							unlock()
							break
						}
					}
					if enabled, _ := flags["tls_redirect"].(bool); !enabled {
						prevFlags := cur.FeatureFlags
						flags["tls_redirect"] = true
						raw, _ := json.Marshal(flags)
						if s.deps.Store.UpdateSiteFeatureFlags(ctx, st.ID, string(raw)) == nil {
							if s.deps.Sites != nil {
								if rErr := s.reconcileSiteVhostUnlocked(ctx, st.ID); rErr != nil {
									_ = s.deps.Store.UpdateSiteFeatureFlags(ctx, st.ID, prevFlags)
									unlock()
									break
								}
							}
							fixed++
						}
					}
					unlock()
					break
				}
			}
		}
		return map[string]any{"fixed_sites": fixed}, nil

	default:
		return nil, fmt.Errorf("unsupported confirmed tool %q", prop.Tool)
	}
}

var (
	reMCPRedirSource = regexp.MustCompile(`^/[a-zA-Z0-9._/~-]{0,255}$`)
	reMCPProxyName   = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{1,31}$`)
	reMCPProxyPath   = regexp.MustCompile(`^/[a-zA-Z0-9._/-]{0,128}$`)
	reMCPSiteID      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
)

var mcpReservedLoopbackPorts = map[int]string{
	22: "ssh", 80: "http", 443: "https", 2222: "sftp", 2375: "docker", 2376: "docker-tls",
	3306: "mariadb", 5432: "postgresql", 6379: "redis", 7080: "litehttpd-webadmin",
	8080: "llstack-panel", 8443: "panel-https", 9100: "node-exporter", 11211: "memcached",
}

func (s *Server) checkDomainAvailableForSite(ctx context.Context, dom string) error {
	if panelDom, ok, _ := s.deps.Store.GetSetting(ctx, "panel.domain"); ok && strings.EqualFold(strings.TrimSpace(panelDom), dom) {
		return fmt.Errorf("domain %q is reserved by the panel console", dom)
	}
	if existing, _ := s.deps.Store.GetDomainByName(ctx, dom); existing != nil {
		return fmt.Errorf("domain %q is already assigned to site %s", dom, existing.SiteID)
	}
	return nil
}

func validateMCPRedirect(src, tgt string, statusCode int) error {
	if statusCode != 301 && statusCode != 302 {
		return errors.New("status_code must be 301 or 302")
	}
	if !reMCPRedirSource.MatchString(src) || ols.HasTemplateInjectionChars(src) {
		return errors.New("invalid source_path (must start with / and use safe URL characters)")
	}
	if tgt == "" || len(tgt) > 2048 || ols.HasTemplateInjectionChars(tgt) {
		return errors.New("invalid target_url")
	}
	low := strings.ToLower(tgt)
	if !strings.HasPrefix(low, "https://") && !strings.HasPrefix(low, "http://") && !strings.HasPrefix(tgt, "/") {
		return errors.New("target_url must start with https://, http://, or /")
	}
	return nil
}

func validateMCPProxy(name, prefix, upstream string) error {
	if !reMCPProxyName.MatchString(name) {
		return errors.New("invalid proxy name (must match ^[a-zA-Z][a-zA-Z0-9_-]{1,31}$)")
	}
	if !reMCPProxyPath.MatchString(prefix) || strings.Contains(prefix, "..") || ols.HasTemplateInjectionChars(prefix) {
		return errors.New("invalid path_prefix")
	}
	if strings.HasPrefix(strings.ToLower(prefix), "/.well-known") {
		return errors.New("cannot proxy /.well-known reserved ACME path")
	}
	port, err := ols.ValidateLoopbackUpstream(upstream)
	if err != nil {
		return err
	}
	if svc, reserved := mcpReservedLoopbackPorts[port]; reserved {
		return fmt.Errorf("port %d (%s) is reserved and cannot be proxied", port, svc)
	}
	return nil
}

// --- MCP Resources & Prompts ---

func listResources() []map[string]any {
	return []map[string]any{
		{"uri": "llstack://system/status", "name": "LLStack System Status", "mimeType": "application/json"},
		{"uri": "llstack://advisor/report", "name": "LLStack Advisor Scorecard", "mimeType": "application/json"},
		{"uri": "llstack://sites", "name": "Managed Sites Inventory", "mimeType": "application/json"},
	}
}

func (s *Server) handleResourceRead(ctx context.Context, p *authPrincipal, rawParams json.RawMessage) (any, *rpcError) {
	var req struct{ URI string `json:"uri"` }
	if err := json.Unmarshal(rawParams, &req); err != nil || req.URI == "" {
		return nil, &rpcError{Code: -32602, Message: "uri is required"}
	}
	var payload any
	switch req.URI {
	case "llstack://system/status":
		payload = map[string]any{"version": s.deps.Version, "protocol": ProtocolVersion, "mcp_allow_write": s.AllowWrite(ctx)}
	case "llstack://advisor/report":
		if !p.IsAdmin {
			return nil, &rpcError{Code: -32003, Message: "admin privileges required"}
		}
		rep, err := s.evalAdvisor(ctx)
		if err != nil {
			return nil, &rpcError{Code: -32000, Message: err.Error()}
		}
		payload = rep
	case "llstack://sites":
		uid := p.User.ID
		if p.IsAdmin {
			uid = 0
		}
		sites, err := s.deps.Store.ListSitesByUserID(ctx, uid)
		if err != nil {
			return nil, &rpcError{Code: -32000, Message: err.Error()}
		}
		payload = sites
	default:
		return nil, &rpcError{Code: -32002, Message: "resource not found: " + req.URI}
	}
	b, _ := json.MarshalIndent(payload, "", "  ")
	return map[string]any{
		"contents": []map[string]any{
			{"uri": req.URI, "mimeType": "application/json", "text": string(b)},
		},
	}, nil
}

func listPrompts() []map[string]any {
	return []map[string]any{
		{"name": "diagnose-site", "description": "Inspect a site's hosting, domains, SSL, redirects, proxies, and recent backup rehearsals.", "arguments": []map[string]any{{"name": "site_id", "required": true}}},
		{"name": "security-hardening-review", "description": "Evaluate Advisor 0-100 posture, open drift findings, and Ed25519 audit chain integrity."},
		{"name": "backup-dr-check", "description": "Audit backup recency and L1/L2 restore rehearsal proof across managed sites."},
	}
}

func (s *Server) handlePromptGet(rawParams json.RawMessage) (any, *rpcError) {
	var req struct {
		Name      string            `json:"name"`
		Arguments map[string]string `json:"arguments"`
	}
	if err := json.Unmarshal(rawParams, &req); err != nil || req.Name == "" {
		return nil, &rpcError{Code: -32602, Message: "prompt name is required"}
	}
	var text string
	switch req.Name {
	case "diagnose-site":
		sid := req.Arguments["site_id"]
		if sid == "" {
			sid = "<site_id>"
		}
		text = fmt.Sprintf("Use get_site_detail, list_site_domains, get_site_hosting, get_ssl_status, ssl_dns_precheck, and list_backup_rehearsals for site_id=%s, then summarize health and remediation actions.", sid)
	case "security-hardening-review":
		text = "Run get_advisor_report, verify_audit_chain, and list_drift_events. Report score, critical findings, and propose safe fixes via Propose-then-Confirm."
	case "backup-dr-check":
		text = "Call list_sites, then list_site_backups and list_backup_rehearsals for each active site. Highlight sites without a passed L1/L2 rehearsal in the last 30 days."
	default:
		return nil, &rpcError{Code: -32602, Message: "unknown prompt: " + req.Name}
	}
	return map[string]any{
		"messages": []map[string]any{
			{"role": "user", "content": map[string]any{"type": "text", "text": text}},
		},
	}, nil
}

// BuildClientSnippets generates ready-to-paste client configs for Claude Code, Codex CLI, and Cursor.
func BuildClientSnippets(baseURL string) map[string]string {
	mcpURL := strings.TrimRight(baseURL, "/") + "/mcp"
	return map[string]string{
		"claude_code": fmt.Sprintf("claude mcp add --transport http llstack %s --header \"Authorization: Bearer $LLSTACK_PAT\"", mcpURL),
		"codex_toml": fmt.Sprintf("[mcp_servers.llstack]\nurl = %q\nbearer_token_env_var = \"LLSTACK_PAT\"\n", mcpURL),
		"cursor_json": fmt.Sprintf("{\n  \"mcpServers\": {\n    \"llstack\": {\n      \"url\": %q,\n      \"headers\": {\n        \"Authorization\": \"Bearer ${env:LLSTACK_PAT}\"\n      }\n    }\n  }\n}\n", mcpURL),
	}
}

// BuildSkillTarGz builds a deterministic tar.gz archive of the embedded skills/llstack/ bundle.
func BuildSkillTarGz() ([]byte, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	err := fs.WalkDir(skills.FS, "llstack", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		data, err := skills.FS.ReadFile(p)
		if err != nil {
			return err
		}
		hdr := &tar.Header{
			Name:    p,
			Mode:    0o644,
			Size:    int64(len(data)),
			ModTime: time.Unix(1700000000, 0).UTC(),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		_, err = tw.Write(data)
		return err
	})
	if err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
