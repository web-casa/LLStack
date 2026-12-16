package priv

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
)

const (
	litehttpdAuditBin   = "/usr/bin/litehttpd-audit"
	litehttpdExplainBin = "/usr/bin/litehttpd-explain"
	litehttpdOutLimit   = 2 << 20 // 2 MiB cap for CLI JSON output
	htaccessMaxBytes    = 256 << 10
)

var (
	reExplainHost = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,253}$`)
	allowedHTTPMethods = map[string]bool{
		"GET": true, "HEAD": true, "POST": true, "PUT": true,
		"DELETE": true, "OPTIONS": true, "PATCH": true,
	}
)

type litehttpdAuditArgs struct {
	Site   string `json:"site"`
	Strict bool   `json:"strict,omitempty"`
}

type litehttpdExplainArgs struct {
	Site              string `json:"site"`
	URI               string `json:"uri"`
	Method            string `json:"method"`
	Host              string `json:"host"`
	IP                string `json:"ip"`
	UA                string `json:"ua,omitempty"`
	HTTPS             bool   `json:"https,omitempty"`
	SimHTTPFails      int    `json:"sim_http_fails,omitempty"`
	SimChallengeFails int    `json:"sim_challenge_fails,omitempty"`
	SimPowCleared     bool   `json:"sim_pow_cleared,omitempty"`
}

type litehttpdHtaccessUpdateArgs struct {
	Site    string `json:"site"`
	Content string `json:"content"`
	Strict  bool   `json:"strict,omitempty"`
}

func hasControlChar(s string) bool {
	for _, r := range s {
		if r == 0 || r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func validateLitehttpdAudit(cfg *runtimeCfg, raw json.RawMessage) (litehttpdAuditArgs, error) {
	var a litehttpdAuditArgs
	if err := strictDecode(raw, &a); err != nil {
		return a, fmt.Errorf("litehttpd.audit: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return a, errors.New("litehttpd.audit: invalid site id")
	}
	if err := cfg.registry.VerifySiteBinding(a.Site, "www-"+a.Site, ""); err != nil {
		return a, fmt.Errorf("litehttpd.audit: %w", err)
	}
	return a, nil
}

func validateLitehttpdExplain(cfg *runtimeCfg, raw json.RawMessage) (litehttpdExplainArgs, error) {
	var a litehttpdExplainArgs
	if err := strictDecode(raw, &a); err != nil {
		return a, fmt.Errorf("litehttpd.explain: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return a, errors.New("litehttpd.explain: invalid site id")
	}
	if err := cfg.registry.VerifySiteBinding(a.Site, "www-"+a.Site, ""); err != nil {
		return a, fmt.Errorf("litehttpd.explain: %w", err)
	}
	if a.URI == "" {
		a.URI = "/"
	}
	if !strings.HasPrefix(a.URI, "/") || len(a.URI) > 1024 || hasControlChar(a.URI) {
		return a, errors.New("litehttpd.explain: uri must start with '/' and contain no control characters")
	}
	if a.Method == "" {
		a.Method = "GET"
	}
	a.Method = strings.ToUpper(a.Method)
	if !allowedHTTPMethods[a.Method] {
		return a, fmt.Errorf("litehttpd.explain: unsupported method %q", a.Method)
	}
	if a.Host == "" {
		a.Host = "localhost"
	}
	if !reExplainHost.MatchString(a.Host) {
		return a, fmt.Errorf("litehttpd.explain: invalid host %q", a.Host)
	}
	if a.IP == "" {
		a.IP = "127.0.0.1"
	}
	if net.ParseIP(a.IP) == nil {
		return a, fmt.Errorf("litehttpd.explain: invalid ip %q", a.IP)
	}
	if len(a.UA) > 256 || hasControlChar(a.UA) {
		return a, errors.New("litehttpd.explain: invalid user-agent")
	}
	if a.SimHTTPFails < 0 || a.SimHTTPFails > 10000 {
		return a, errors.New("litehttpd.explain: sim_http_fails out of bounds (0..10000)")
	}
	if a.SimChallengeFails < 0 || a.SimChallengeFails > 1000 {
		return a, errors.New("litehttpd.explain: sim_challenge_fails out of bounds (0..1000)")
	}
	return a, nil
}

func validateLitehttpdHtaccessUpdate(cfg *runtimeCfg, raw json.RawMessage) (litehttpdHtaccessUpdateArgs, error) {
	var a litehttpdHtaccessUpdateArgs
	if err := strictDecode(raw, &a); err != nil {
		return a, fmt.Errorf("litehttpd.htaccess_update: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return a, errors.New("litehttpd.htaccess_update: invalid site id")
	}
	if err := cfg.registry.VerifySiteBinding(a.Site, "www-"+a.Site, ""); err != nil {
		return a, fmt.Errorf("litehttpd.htaccess_update: %w", err)
	}
	if len(a.Content) > htaccessMaxBytes || strings.ContainsRune(a.Content, 0) {
		return a, errors.New("litehttpd.htaccess_update: content exceeds 256 KiB or contains NUL")
	}
	if HasHtaccessDetectionOnly(a.Content) {
		return a, errors.New("litehttpd.htaccess_update: SecRuleEngine DetectionOnly is forbidden in .htaccess (LiteHTTPD modsec-bridge treats DetectionOnly as On; use On/Off or native OLS mod_security)")
	}
	return a, nil
}

// HasHtaccessDetectionOnly normalizes Apache line continuations (trailing backslash)
// and surrounding quotes so quoted/multiline `SecRuleEngine DetectionOnly` cannot bypass
// the modsec-bridge guardrail at the root privilege boundary.
func HasHtaccessDetectionOnly(htaccess string) bool {
	norm := strings.ReplaceAll(htaccess, "\r\n", "\n")
	rawLines := strings.Split(norm, "\n")
	var logical []string
	var cur strings.Builder
	for _, rl := range rawLines {
		trimmedRight := strings.TrimRight(rl, " \t")
		if strings.HasSuffix(trimmedRight, `\`) {
			cur.WriteString(strings.TrimSuffix(trimmedRight, `\`))
			cur.WriteByte(' ')
			continue
		}
		cur.WriteString(rl)
		logical = append(logical, cur.String())
		cur.Reset()
	}
	if cur.Len() > 0 {
		logical = append(logical, cur.String())
	}
	for _, line := range logical {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		fields := strings.Fields(t)
		if len(fields) < 2 {
			continue
		}
		directive := strings.Trim(fields[0], `"'`)
		value := strings.Trim(fields[1], `"'`)
		if strings.EqualFold(directive, "SecRuleEngine") && strings.EqualFold(value, "DetectionOnly") {
			return true
		}
	}
	return false
}
