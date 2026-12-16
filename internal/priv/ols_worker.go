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

// detectOLSWorker dynamically reads the OLS/LiteHTTPD worker user and group
// from httpd_config.conf (matching litehttpd.spec's Scheme A1 detection).
func detectOLSWorker(confPath string) (workerUser, workerGroup string) {
	if confPath == "" {
		confPath = defaultOLSConfPath
	}
	if b, err := os.ReadFile(confPath); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			switch fields[0] {
			case "user":
				if workerUser == "" && reUserName.MatchString(fields[1]) {
					workerUser = fields[1]
				}
			case "group":
				if workerGroup == "" && reUserName.MatchString(fields[1]) {
					workerGroup = fields[1]
				}
			}
		}
	}
	if workerUser == "" {
		workerUser = "nobody"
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
	return workerUser, workerGroup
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
