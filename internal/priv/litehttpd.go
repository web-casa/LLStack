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
	Site              string   `json:"site"`
	URI               string   `json:"uri"`
	Method            string   `json:"method"`
	Host              string   `json:"host"`
	IP                string   `json:"ip"`
	UA                string   `json:"ua,omitempty"`
	HTTPS             bool     `json:"https,omitempty"`
	SimHTTPFails      int      `json:"sim_http_fails,omitempty"`
	SimChallengeFails int      `json:"sim_challenge_fails,omitempty"`
	SimPowCleared     bool     `json:"sim_pow_cleared,omitempty"`
	AuthHeader        string   `json:"auth_header,omitempty"`
	Headers           []string `json:"headers,omitempty"`
	UseBotBundle      bool     `json:"use_bot_bundle,omitempty"`
}

const (
	explainMaxHeaders      = 16
	explainMaxHeadersBytes = 512
	explainMaxAuthBytes    = 4096
)

var forbiddenExplainHeaderNames = map[string]bool{
	"authorization":       true,
	"proxy-authorization": true,
	"cookie":              true,
	"set-cookie":          true,
	"x-api-key":           true,
	"signature":           true,
	"signature-input":     true,
}

func isRFC7230TokenChar(c byte) bool {
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	default:
		return false
	}
}

var forbiddenExplainHeaderSubstrings = []string{
	"token",
	"secret",
	"api-key",
	"apikey",
	"passwd",
	"password",
	"credential",
	"auth",
}

func isForbiddenExplainHeader(lowerName string) bool {
	if forbiddenExplainHeaderNames[lowerName] {
		return true
	}
	if strings.HasPrefix(lowerName, "x-litehttpd-edgeauth-") {
		return true
	}
	for _, sub := range forbiddenExplainHeaderSubstrings {
		if strings.Contains(lowerName, sub) {
			return true
		}
	}
	return false
}

func validateExplainHeaders(headers []string) ([]string, error) {
	if len(headers) > explainMaxHeaders {
		return nil, fmt.Errorf("litehttpd.explain: too many headers (max %d)", explainMaxHeaders)
	}
	if len(headers) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(headers))
	totalBytes := 0
	for _, raw := range headers {
		if hasControlChar(raw) {
			return nil, errors.New("litehttpd.explain: header must not contain control characters")
		}
		colon := strings.IndexByte(raw, ':')
		if colon <= 0 {
			return nil, errors.New("litehttpd.explain: each header must be in 'Name: Value' format")
		}
		name := raw[:colon]
		if len(name) > 64 {
			return nil, errors.New("litehttpd.explain: header name too long")
		}
		for i := 0; i < len(name); i++ {
			if !isRFC7230TokenChar(name[i]) {
				return nil, fmt.Errorf("litehttpd.explain: invalid RFC 7230 header name %q", name)
			}
		}
		lower := strings.ToLower(name)
		if isForbiddenExplainHeader(lower) {
			return nil, fmt.Errorf("litehttpd.explain: sensitive header %q is forbidden in --header argv (use auth_header for Authorization)", name)
		}
		val := strings.TrimSpace(raw[colon+1:])
		if hasControlChar(val) {
			return nil, errors.New("litehttpd.explain: header value must not contain control characters")
		}
		entry := name + ": " + val
		totalBytes += len(entry)
		if totalBytes > explainMaxHeadersBytes {
			return nil, fmt.Errorf("litehttpd.explain: total headers length exceeds %d bytes", explainMaxHeadersBytes)
		}
		out = append(out, entry)
	}
	return out, nil
}

func validateExplainAuthHeader(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if len(raw) > explainMaxAuthBytes || hasControlChar(raw) {
		return "", errors.New("litehttpd.explain: invalid auth_header (max 4096 bytes, single line without control characters)")
	}
	return strings.TrimSpace(raw), nil
}

type litehttpdHtaccessUpdateArgs struct {
	Site           string `json:"site"`
	Content        string `json:"content"`
	Strict         bool   `json:"strict,omitempty"`
	ExpectedSHA256 string `json:"expected_sha256,omitempty"`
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
	authHdr, err := validateExplainAuthHeader(a.AuthHeader)
	if err != nil {
		return a, err
	}
	a.AuthHeader = authHdr
	normHeaders, err := validateExplainHeaders(a.Headers)
	if err != nil {
		return a, err
	}
	a.Headers = normHeaders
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
	if a.ExpectedSHA256 != "" && a.ExpectedSHA256 != "absent" {
		a.ExpectedSHA256 = strings.ToLower(strings.TrimSpace(a.ExpectedSHA256))
		if len(a.ExpectedSHA256) != 64 {
			return a, errors.New("litehttpd.htaccess_update: expected_sha256 must be 'absent' or 64 lowercase hex characters")
		}
		for _, c := range a.ExpectedSHA256 {
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return a, errors.New("litehttpd.htaccess_update: expected_sha256 must be lowercase hex")
			}
		}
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
