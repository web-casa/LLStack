package priv

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

const (
	litehttpdPolicyBin        = "/usr/bin/litehttpd-policy"
	litehttpdPolicyFallback   = "/usr/local/lsws/bin/litehttpd-policy"
	litehttpdFirewalldBin     = "/usr/bin/litehttpd-firewalld"
	litehttpdFirewalldAlt     = "/usr/local/lsws/bin/litehttpd-firewalld"
	litehttpdUpdateBotsBin    = "/usr/bin/litehttpd-update-verified-bots"
	litehttpdUpdateBotsAlt    = "/usr/local/lsws/bin/litehttpd-update-verified-bots"
	litehttpdFirewalldSock    = "/run/litehttpd-firewalld/firewall.sock"
	litehttpdMetricsShmPath   = "/run/litehttpd/metrics.shm"
	flushAllConfirmToken      = "FLUSH-ALL-BANS"
	maxFirewalldBanTTLSeconds = 2592000 // 30 days
)

var (
	rePolicyKeyID   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}$`)
	rePolicyExpires = regexp.MustCompile(`^\+[1-9][0-9]{0,2}[dh]$`)
	reBundleBotID   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	validFWSources  = map[string]bool{
		"manual":        true,
		"bot-challenge": true,
		"brute-force":   true,
		"rate-limit":    true,
		"ai-policy":     true,
		"waf":           true,
		"worker":        true,
	}
	maxWhitelistNoteBytes = 128
	protectedCIDRs = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),      // RFC1918
		netip.MustParsePrefix("172.16.0.0/12"),   // RFC1918
		netip.MustParsePrefix("192.168.0.0/16"),  // RFC1918
		netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT RFC6598
		netip.MustParsePrefix("fc00::/7"),        // IPv6 ULA
	}
)

type verifiedBotsCheckArgs struct{}
type verifiedBotsUpdateArgs struct{}
type modsecNativeStatusArgs struct{}

type policyStatusArgs struct {
	Site string `json:"site,omitempty"`
}

type policyKeygenArgs struct {
	KeyID  string `json:"kid"`
	Rotate bool   `json:"rotate,omitempty"`
}

type policyRevokeKeyArgs struct {
	KeyID string `json:"kid"`
}

type policySignArgs struct {
	Site             string `json:"site"`
	Version          int64  `json:"version"`
	Expires          string `json:"expires,omitempty"`
	GenerateManifest bool   `json:"generate_manifest,omitempty"`
	ExpectedSHA256   string `json:"expected_sha256,omitempty"`
}

type policyVerifyArgs struct {
	Site string `json:"site"`
}

type policyUnlockArgs struct {
	Site    string `json:"site"`
	Confirm string `json:"confirm"`
}

type firewalldStatusArgs struct {
	Source string `json:"source,omitempty"`
}

type firewalldMetricsArgs struct{}

type firewalldBanArgs struct {
	Target string `json:"target"` // IP or canonical CIDR
	TTL    int64  `json:"ttl,omitempty"`
	Source string `json:"source,omitempty"`
}

type firewalldUnbanArgs struct {
	Target string `json:"target"`
}

type firewalldFlushArgs struct {
	Source  string `json:"source,omitempty"`
	All     bool   `json:"all,omitempty"`
	Confirm string `json:"confirm,omitempty"`
}

type firewalldWhitelistArgs struct{}

type firewalldAllowArgs struct {
	Target string `json:"target"`
	Note   string `json:"note,omitempty"`
	Force  bool   `json:"force,omitempty"`
}

type firewalldUnallowArgs struct {
	Target string `json:"target"`
}

func validatePolicyStatus(cfg *runtimeCfg, raw json.RawMessage) (policyStatusArgs, error) {
	var a policyStatusArgs
	if len(raw) > 0 && string(raw) != "null" && string(raw) != "{}" {
		if err := strictDecode(raw, &a); err != nil {
			return a, fmt.Errorf("litehttpd.policy_status: %w", err)
		}
	}
	if a.Site != "" {
		if !reSiteID.MatchString(a.Site) {
			return a, errors.New("litehttpd.policy_status: invalid site id")
		}
		if err := cfg.registry.VerifySiteBinding(a.Site, "www-"+a.Site, ""); err != nil {
			return a, fmt.Errorf("litehttpd.policy_status: %w", err)
		}
	}
	return a, nil
}

func validatePolicyKeygen(raw json.RawMessage) (policyKeygenArgs, error) {
	var a policyKeygenArgs
	if err := strictDecode(raw, &a); err != nil {
		return a, fmt.Errorf("litehttpd.policy_keygen: %w", err)
	}
	if !rePolicyKeyID.MatchString(a.KeyID) {
		return a, errors.New("litehttpd.policy_keygen: invalid kid (alphanumeric/._-, 1..48 chars)")
	}
	return a, nil
}

func validatePolicyRevokeKey(raw json.RawMessage) (policyRevokeKeyArgs, error) {
	var a policyRevokeKeyArgs
	if err := strictDecode(raw, &a); err != nil {
		return a, fmt.Errorf("litehttpd.policy_revoke_key: %w", err)
	}
	if !rePolicyKeyID.MatchString(a.KeyID) {
		return a, errors.New("litehttpd.policy_revoke_key: invalid kid")
	}
	return a, nil
}

func validatePolicySign(cfg *runtimeCfg, raw json.RawMessage) (policySignArgs, error) {
	var a policySignArgs
	if err := strictDecode(raw, &a); err != nil {
		return a, fmt.Errorf("litehttpd.policy_sign: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return a, errors.New("litehttpd.policy_sign: invalid site id")
	}
	if err := cfg.registry.VerifySiteBinding(a.Site, "www-"+a.Site, ""); err != nil {
		return a, fmt.Errorf("litehttpd.policy_sign: %w", err)
	}
	if a.Version < 1 || a.Version > 1_000_000_000 {
		return a, errors.New("litehttpd.policy_sign: version must be between 1 and 1000000000")
	}
	if a.Expires == "" {
		a.Expires = "+30d"
	}
	if !rePolicyExpires.MatchString(a.Expires) {
		return a, errors.New("litehttpd.policy_sign: expires must match +<N>d or +<N>h (e.g. +30d, +72h)")
	}
	if a.ExpectedSHA256 != "" {
		a.ExpectedSHA256 = strings.ToLower(strings.TrimSpace(a.ExpectedSHA256))
		if len(a.ExpectedSHA256) != 64 {
			return a, errors.New("litehttpd.policy_sign: expected_sha256 must be 64 hex characters")
		}
		for _, c := range a.ExpectedSHA256 {
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return a, errors.New("litehttpd.policy_sign: expected_sha256 must be lowercase hex")
			}
		}
	}
	return a, nil
}

func validatePolicyVerify(cfg *runtimeCfg, raw json.RawMessage) (policyVerifyArgs, error) {
	var a policyVerifyArgs
	if err := strictDecode(raw, &a); err != nil {
		return a, fmt.Errorf("litehttpd.policy_verify: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return a, errors.New("litehttpd.policy_verify: invalid site id")
	}
	if err := cfg.registry.VerifySiteBinding(a.Site, "www-"+a.Site, ""); err != nil {
		return a, fmt.Errorf("litehttpd.policy_verify: %w", err)
	}
	return a, nil
}

func validatePolicyUnlock(cfg *runtimeCfg, raw json.RawMessage) (policyUnlockArgs, error) {
	var a policyUnlockArgs
	if err := strictDecode(raw, &a); err != nil {
		return a, fmt.Errorf("litehttpd.policy_unlock: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return a, errors.New("litehttpd.policy_unlock: invalid site id")
	}
	if err := cfg.registry.VerifySiteBinding(a.Site, "www-"+a.Site, ""); err != nil {
		return a, fmt.Errorf("litehttpd.policy_unlock: %w", err)
	}
	expected := "UNLOCK-POLICY-" + a.Site
	if a.Confirm != expected {
		return a, fmt.Errorf("litehttpd.policy_unlock: explicit confirmation token %q required", expected)
	}
	return a, nil
}

// ValidateFirewalldTarget validates an IP or canonical CIDR target for ban/unban,
// rejecting loopback, unspecified, link-local, multicast, RFC1918/CGNAT/ULA private ranges,
// IPv4-mapped IPv6 prefix bypasses, and overly broad CIDRs (IPv4 < /16, IPv6 < /48).
func ValidateFirewalldTarget(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 64 || hasControlChar(s) {
		return "", errors.New("invalid IP or CIDR target")
	}
	if strings.Contains(s, "/") {
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			return "", fmt.Errorf("invalid CIDR %q: %w", s, err)
		}
		// Unmap IPv4-mapped IPv6 prefixes (e.g. ::ffff:10.0.0.0/104 -> 10.0.0.0/8)
		// so they cannot bypass IPv4 prefix length or private-range guards.
		rawAddr := pfx.Addr()
		if rawAddr.Zone() != "" {
			return "", fmt.Errorf("refusing IPv6 zone identifier in CIDR %q", s)
		}
		bits := pfx.Bits()
		if rawAddr.Is4In6() {
			if bits < 96 {
				return "", errors.New("refusing overly broad IPv4-mapped IPv6 CIDR")
			}
			pfx = netip.PrefixFrom(rawAddr.Unmap(), bits-96).Masked()
		} else {
			pfx = pfx.Masked()
		}
		addr := pfx.Addr()
		if err := rejectProtectedAddr(addr); err != nil {
			return "", err
		}
		for _, prot := range protectedCIDRs {
			if pfx.Overlaps(prot) {
				return "", fmt.Errorf("refusing private/reserved CIDR overlapping %s", prot.String())
			}
		}
		if addr.Is4() && pfx.Bits() < 16 {
			return "", errors.New("IPv4 CIDR prefix /16 or narrower is required (refusing overly broad ban)")
		}
		if addr.Is6() && pfx.Bits() < 48 {
			return "", errors.New("IPv6 CIDR prefix /48 or narrower is required (refusing overly broad ban)")
		}
		return pfx.String(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", fmt.Errorf("invalid IP %q: %w", s, err)
	}
	if addr.Zone() != "" {
		return "", fmt.Errorf("refusing IPv6 zone identifier in IP %q", s)
	}
	addr = addr.Unmap()
	if err := rejectProtectedAddr(addr); err != nil {
		return "", err
	}
	for _, prot := range protectedCIDRs {
		if prot.Contains(addr) {
			return "", fmt.Errorf("refusing private/reserved address in %s", prot.String())
		}
	}
	return addr.String(), nil
}

func rejectProtectedAddr(addr netip.Addr) error {
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() {
		return fmt.Errorf("refusing protected address %s", addr.String())
	}
	if addr.Is4() && addr.String() == "255.255.255.255" {
		return errors.New("refusing broadcast address 255.255.255.255")
	}
	return nil
}

var whitelistDeniedCIDRs = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("ff00::/8"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("255.255.255.255/32"),
}

// ValidateFirewalldWhitelistTarget validates an IP or canonical CIDR target for
// whitelist allow/unallow. Unlike ValidateFirewalldTarget (bans), private/VPN
// ranges (RFC1918, CGNAT 100.64.0.0/10, ULA fc00::/7) are allowed, while
// 0.0.0.0/0, ::/0, loopback, link-local, multicast, broadcast, special-purpose
// reserved/documentation/NAT64 ranges, zone-scoped IPv6, control chars,
// and overly broad CIDRs (IPv4 < /8, IPv6 < /32) remain rejected.
func ValidateFirewalldWhitelistTarget(raw string) (string, error) {
	if hasControlChar(raw) {
		return "", errors.New("invalid IP or CIDR target: control characters forbidden")
	}
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 64 {
		return "", errors.New("invalid IP or CIDR target")
	}
	if strings.Contains(s, "/") {
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			return "", fmt.Errorf("invalid CIDR %q: %w", s, err)
		}
		rawAddr := pfx.Addr()
		if rawAddr.Zone() != "" {
			return "", fmt.Errorf("refusing IPv6 zone identifier in CIDR %q", s)
		}
		bits := pfx.Bits()
		if rawAddr.Is4In6() {
			if bits < 96 {
				return "", errors.New("refusing overly broad IPv4-mapped IPv6 CIDR")
			}
			pfx = netip.PrefixFrom(rawAddr.Unmap(), bits-96).Masked()
		} else {
			pfx = pfx.Masked()
		}
		addr := pfx.Addr()
		if pfx.Bits() == 0 {
			return "", fmt.Errorf("refusing catch-all CIDR %s", pfx.String())
		}
		if addr.Is4() && pfx.Bits() < 8 {
			return "", errors.New("IPv4 whitelist CIDR prefix /8 or narrower is required")
		}
		if addr.Is6() && pfx.Bits() < 32 {
			return "", errors.New("IPv6 whitelist CIDR prefix /32 or narrower is required")
		}
		if err := rejectProtectedAddr(addr); err != nil {
			return "", err
		}
		for _, denied := range whitelistDeniedCIDRs {
			if pfx.Overlaps(denied) {
				return "", fmt.Errorf("refusing protected CIDR overlapping %s", denied.String())
			}
		}
		return pfx.String(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", fmt.Errorf("invalid IP %q: %w", s, err)
	}
	if addr.Zone() != "" {
		return "", fmt.Errorf("refusing IPv6 zone identifier in IP %q", s)
	}
	addr = addr.Unmap()
	if err := rejectProtectedAddr(addr); err != nil {
		return "", err
	}
	for _, denied := range whitelistDeniedCIDRs {
		if denied.Contains(addr) {
			return "", fmt.Errorf("refusing protected address in %s", denied.String())
		}
	}
	return addr.String(), nil
}

func validateFirewalldAllow(raw json.RawMessage) (firewalldAllowArgs, error) {
	var a firewalldAllowArgs
	if err := strictDecode(raw, &a); err != nil {
		return a, fmt.Errorf("litehttpd.firewalld_allow: %w", err)
	}
	canon, err := ValidateFirewalldWhitelistTarget(a.Target)
	if err != nil {
		return a, fmt.Errorf("litehttpd.firewalld_allow: %w", err)
	}
	a.Target = canon
	if hasControlChar(a.Note) {
		return a, errors.New("litehttpd.firewalld_allow: note must not contain control characters")
	}
	note := strings.TrimSpace(a.Note)
	if len(note) > maxWhitelistNoteBytes {
		return a, fmt.Errorf("litehttpd.firewalld_allow: note exceeds %d bytes", maxWhitelistNoteBytes)
	}
	if strings.ContainsRune(note, ',') {
		return a, errors.New("litehttpd.firewalld_allow: note must not contain ','")
	}
	a.Note = note
	return a, nil
}

func validateFirewalldUnallow(raw json.RawMessage) (firewalldUnallowArgs, error) {
	var a firewalldUnallowArgs
	if err := strictDecode(raw, &a); err != nil {
		return a, fmt.Errorf("litehttpd.firewalld_unallow: %w", err)
	}
	canon, err := ValidateFirewalldWhitelistTarget(a.Target)
	if err != nil {
		return a, fmt.Errorf("litehttpd.firewalld_unallow: %w", err)
	}
	a.Target = canon
	return a, nil
}

func validateFirewalldStatus(raw json.RawMessage) (firewalldStatusArgs, error) {
	var a firewalldStatusArgs
	if len(raw) > 0 && string(raw) != "null" && string(raw) != "{}" {
		if err := strictDecode(raw, &a); err != nil {
			return a, fmt.Errorf("litehttpd.firewalld_status: %w", err)
		}
	}
	if a.Source != "" && !validFWSources[a.Source] {
		return a, fmt.Errorf("litehttpd.firewalld_status: unknown source %q", a.Source)
	}
	return a, nil
}

func validateFirewalldBan(raw json.RawMessage) (firewalldBanArgs, error) {
	var a firewalldBanArgs
	if err := strictDecode(raw, &a); err != nil {
		return a, fmt.Errorf("litehttpd.firewalld_ban: %w", err)
	}
	canon, err := ValidateFirewalldTarget(a.Target)
	if err != nil {
		return a, fmt.Errorf("litehttpd.firewalld_ban: %w", err)
	}
	a.Target = canon
	if a.TTL < 0 || a.TTL > maxFirewalldBanTTLSeconds {
		return a, fmt.Errorf("litehttpd.firewalld_ban: ttl must be between 0 (permanent) and %d seconds", maxFirewalldBanTTLSeconds)
	}
	if a.Source == "" {
		a.Source = "manual"
	}
	if !validFWSources[a.Source] {
		return a, fmt.Errorf("litehttpd.firewalld_ban: unknown source %q", a.Source)
	}
	return a, nil
}

func validateFirewalldUnban(raw json.RawMessage) (firewalldUnbanArgs, error) {
	var a firewalldUnbanArgs
	if err := strictDecode(raw, &a); err != nil {
		return a, fmt.Errorf("litehttpd.firewalld_unban: %w", err)
	}
	canon, err := ValidateFirewalldTarget(a.Target)
	if err != nil {
		return a, fmt.Errorf("litehttpd.firewalld_unban: %w", err)
	}
	a.Target = canon
	return a, nil
}

func validateFirewalldFlush(raw json.RawMessage) (firewalldFlushArgs, error) {
	var a firewalldFlushArgs
	if err := strictDecode(raw, &a); err != nil {
		return a, fmt.Errorf("litehttpd.firewalld_flush: %w", err)
	}
	if a.All {
		if a.Confirm != flushAllConfirmToken {
			return a, fmt.Errorf("litehttpd.firewalld_flush: flushing all bans requires confirm=%q", flushAllConfirmToken)
		}
		if a.Source != "" {
			return a, errors.New("litehttpd.firewalld_flush: specify either all=true or source, not both")
		}
		return a, nil
	}
	if !validFWSources[a.Source] {
		return a, fmt.Errorf("litehttpd.firewalld_flush: source is required when all=false (valid: manual, bot-challenge, brute-force, rate-limit, ai-policy, waf, worker)")
	}
	return a, nil
}

// VerifiedBotsBundleSummary summarizes static inspection of /etc/litehttpd/verified-bots.conf.
type VerifiedBotsBundleSummary struct {
	BotsCount        int      `json:"bots_count"`
	CIDRsCount       int      `json:"cidrs_count"`
	ActiveKeysCount  int      `json:"active_keys_count"`
	ExpiredKeysCount int      `json:"expired_keys_count"`
	BotIDs           []string `json:"bot_ids"`
}

// ParseVerifiedBotsBundle parses verified-bots.conf syntax to verify non-emptiness and expiry
// before allowing AIPolicyVerify to be enabled (fail-closed HTTP 500 guard).
func ParseVerifiedBotsBundle(content string, nowUnix int64) (VerifiedBotsBundleSummary, error) {
	var sum VerifiedBotsBundleSummary
	seenBots := make(map[string]bool)
	lines := strings.Split(content, "\n")
	for idx, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return sum, fmt.Errorf("line %d: malformed directive", idx+1)
		}
		switch fields[0] {
		case "bot":
			id := fields[1]
			if !reBundleBotID.MatchString(id) {
				return sum, fmt.Errorf("line %d: invalid bot id %q", idx+1, id)
			}
			if !seenBots[id] {
				seenBots[id] = true
				sum.BotIDs = append(sum.BotIDs, id)
				sum.BotsCount++
			}
		case "cidr":
			if _, err := netip.ParsePrefix(fields[1]); err != nil {
				return sum, fmt.Errorf("line %d: invalid cidr %q", idx+1, fields[1])
			}
			hasBot := false
			for _, tok := range fields[2:] {
				if strings.HasPrefix(tok, "bot=") && reBundleBotID.MatchString(strings.TrimPrefix(tok, "bot=")) {
					hasBot = true
				}
			}
			if !hasBot {
				return sum, fmt.Errorf("line %d: cidr directive missing valid bot=<id>", idx+1)
			}
			sum.CIDRsCount++
		case "key":
			if !rePolicyKeyID.MatchString(fields[1]) {
				return sum, fmt.Errorf("line %d: invalid key id %q", idx+1, fields[1])
			}
			var hasBot, hasAlg, hasPub, expired bool
			for _, tok := range fields[2:] {
				switch {
				case strings.HasPrefix(tok, "bot="):
					hasBot = reBundleBotID.MatchString(strings.TrimPrefix(tok, "bot="))
				case strings.HasPrefix(tok, "alg="):
					hasAlg = strings.EqualFold(strings.TrimPrefix(tok, "alg="), "ed25519")
				case strings.HasPrefix(tok, "pub="):
					hasPub = len(strings.TrimPrefix(tok, "pub=")) >= 4
				case strings.HasPrefix(tok, "expires="):
					val := strings.TrimPrefix(tok, "expires=")
					ts, err := strconv.ParseInt(val, 10, 64)
					if err != nil {
						return sum, fmt.Errorf("line %d: invalid expires value %q", idx+1, val)
					}
					if ts <= nowUnix {
						expired = true
					}
				default:
					return sum, fmt.Errorf("line %d: unknown key attribute %q", idx+1, tok)
				}
			}
			if !hasBot || !hasAlg || !hasPub {
				return sum, fmt.Errorf("line %d: key directive missing required bot=/alg=ed25519/pub= attributes", idx+1)
			}
			if expired {
				sum.ExpiredKeysCount++
			} else {
				sum.ActiveKeysCount++
			}
		default:
			return sum, fmt.Errorf("line %d: unknown directive %q", idx+1, fields[0])
		}
	}
	return sum, nil
}
