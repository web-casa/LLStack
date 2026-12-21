package priv

import (
	"os"
	"os/user"
	"path"
	"regexp"
	"strings"
)

const defaultOLSConfPath = "/usr/local/lsws/conf/httpd_config.conf"

var (
	reRemiPHPDir = regexp.MustCompile(`^php([0-9])([0-9])$`)
	rePHPVer     = regexp.MustCompile(`^8\.[0-6]$`)
)

// OLSIdentity captures the parsed OpenLiteSpeed / LiteHTTPD runtime identity
// and worker isolation settings from httpd_config.conf.
type OLSIdentity struct {
	MasterUser         string `json:"master_user"`
	WorkerUser         string `json:"worker_user"`
	WorkerGroup        string `json:"worker_group"`
	WorkerVault        bool   `json:"worker_vault"`
	WorkerVaultUnknown bool   `json:"worker_vault_unknown,omitempty"`
}

var privilegedOLSGroups = map[string]bool{
	"root":   true,
	"wheel":  true,
	"sudo":   true,
	"docker": true,
	"adm":    true,
}

// stripInlineComment strips an unquoted '#' comment (at start of line or preceded
// by space/tab) while leaving quoted strings intact.
func stripInlineComment(line string) string {
	var quote byte
	escaped := false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if escaped {
			escaped = false
			continue
		}
		if quote != 0 {
			if ch == '\\' && quote == '"' {
				escaped = true
			} else if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			continue
		}
		if ch == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return line[:i]
		}
	}
	return line
}

// detectOLSIdentity parses top-level user, group, workerUser, and workerVault from
// httpd_config.conf with brace-depth tracking, tri-state workerVault semantics,
// and safe fallback rules for worker identity and group.
func detectOLSIdentity(confPath string) OLSIdentity {
	if confPath == "" {
		confPath = defaultOLSConfPath
	}
	var masterUser, workerUser, workerGroup string
	var workerVault, workerVaultUnknown bool

	b, err := os.ReadFile(confPath)
	if err != nil {
		workerVaultUnknown = true
	} else {
		depth := 0
		inHeredoc := ""
		for _, rawLine := range strings.Split(string(b), "\n") {
			if inHeredoc != "" {
				if strings.TrimSpace(strings.TrimSuffix(rawLine, "\r")) == inHeredoc {
					inHeredoc = ""
				}
				continue
			}
			uncommented := stripInlineComment(strings.TrimSuffix(rawLine, "\r"))
			line := strings.TrimSpace(uncommented)
			if line == "" {
				continue
			}
			if idx := strings.Index(line, "<<<"); idx >= 0 {
				marker := strings.TrimSpace(line[idx+3:])
				if marker != "" && !strings.ContainsAny(marker, " \t{}") {
					inHeredoc = marker
					continue
				}
			}
			if depth == 0 {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					switch fields[0] {
					case "user":
						if masterUser == "" && reUserName.MatchString(fields[1]) {
							masterUser = fields[1]
						}
					case "group":
						if workerGroup == "" && reUserName.MatchString(fields[1]) {
							workerGroup = fields[1]
						}
					case "workerUser":
						if workerUser == "" && reUserName.MatchString(fields[1]) {
							workerUser = fields[1]
						}
					case "workerVault":
						switch strings.ToLower(fields[1]) {
						case "1", "on", "true":
							workerVault = true
						case "0", "off", "false":
							workerVault = false
						default:
							workerVault = false
							workerVaultUnknown = true
						}
					}
				}
			}
			var quote byte
			escaped := false
			for i := 0; i < len(uncommented); i++ {
				ch := uncommented[i]
				if escaped {
					escaped = false
					continue
				}
				if quote != 0 {
					if ch == '\\' && quote == '"' {
						escaped = true
					} else if ch == quote {
						quote = 0
					}
					continue
				}
				if ch == '"' || ch == '\'' {
					quote = ch
					continue
				}
				if ch == '{' {
					depth++
				} else if ch == '}' && depth > 0 {
					depth--
				}
			}
		}
		if workerVaultUnknown {
			workerVault = false
		}
	}

	if masterUser == "" {
		masterUser = "nobody"
	}

	resolvedWorker := masterUser
	if workerUser != "" {
		if confPath == defaultOLSConfPath {
			if _, err := user.Lookup(workerUser); err == nil {
				resolvedWorker = workerUser
			}
		} else {
			resolvedWorker = workerUser
		}
	}

	if workerGroup != "" && privilegedOLSGroups[strings.ToLower(workerGroup)] {
		workerGroup = ""
	}
	if workerGroup == "" {
		if _, err := user.LookupGroup("nogroup"); err == nil {
			workerGroup = "nogroup"
		} else if _, err := user.LookupGroup("nobody"); err == nil {
			workerGroup = "nobody"
		} else {
			workerGroup = "root"
		}
	}

	return OLSIdentity{
		MasterUser:         masterUser,
		WorkerUser:         resolvedWorker,
		WorkerGroup:        workerGroup,
		WorkerVault:        workerVault,
		WorkerVaultUnknown: workerVaultUnknown,
	}
}

// detectOLSWorker dynamically reads the OLS/LiteHTTPD worker user and group
// from httpd_config.conf (matching litehttpd.spec's Scheme A1 detection).
func detectOLSWorker(confPath string) (workerUser, workerGroup string) {
	id := detectOLSIdentity(confPath)
	return id.WorkerUser, id.WorkerGroup
}

// resolveLSPHPBinary resolves the lsphp binary for phpVersion (e.g. "8.5"),
// preferring REMI EL9/EL10 paths (/opt/remi/php85/root/usr/bin/lsphp) and
// falling back to /usr/local/lsws/lsphp85/bin/lsphp.
func resolveLSPHPBinary(phpVersion string) string {
	digits := strings.ReplaceAll(phpVersion, ".", "")
	candidates := []string{
		path.Join("/opt/remi", "php"+digits, "root/usr/bin/lsphp"),
		path.Join("/usr/local/lsws", "lsphp"+digits, "bin/lsphp"),
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	return candidates[0]
}

// detectInstalledPHPVersions scans REMI (/opt/remi/phpNN/root/usr/bin/lsphp)
// and LiteSpeed (/usr/local/lsws/lsphpNN/bin/lsphp) installations.
func detectInstalledPHPVersions() (versions map[string]bool, paths map[string]string) {
	versions = map[string]bool{}
	paths = map[string]string{}

	if entries, err := os.ReadDir("/usr/local/lsws"); err == nil {
		for _, e := range entries {
			if !e.IsDir() || !reLSPhpDir.MatchString(e.Name()) {
				continue
			}
			binPath := path.Join("/usr/local/lsws", e.Name(), "bin", "lsphp")
			if st, err := os.Stat(binPath); err == nil && !st.IsDir() {
				ver := e.Name()[5:6] + "." + e.Name()[6:]
				versions[ver] = true
				paths[ver] = binPath
			}
		}
	}

	// REMI takes priority when both REMI and legacy /usr/local/lsws exist.
	if entries, err := os.ReadDir("/opt/remi"); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			m := reRemiPHPDir.FindStringSubmatch(e.Name())
			if len(m) != 3 {
				continue
			}
			binPath := path.Join("/opt/remi", e.Name(), "root/usr/bin/lsphp")
			if st, err := os.Stat(binPath); err == nil && !st.IsDir() {
				ver := m[1] + "." + m[2]
				versions[ver] = true
				paths[ver] = binPath
			}
		}
	}

	return versions, paths
}
