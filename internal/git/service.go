package git

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"

	"github.com/web-casa/llstack-panel/internal/audit"
	"github.com/web-casa/llstack-panel/internal/crypto"
	"github.com/web-casa/llstack-panel/internal/store"
)

var (
	// ErrInvalidConfig indicates invalid or unsafe Git deployment parameters.
	ErrInvalidConfig = errors.New("invalid git deployment configuration")
	// ErrDeployRunning indicates a Git deploy is already executing for this site.
	ErrDeployRunning = errors.New("a git deployment is already running for this site")

	reBranch     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$`)
	reSCPGitURL  = regexp.MustCompile(`^[A-Za-z0-9._-]+@([A-Za-z0-9.-]+):[A-Za-z0-9._/@-]+$`)
	reDeployPath = regexp.MustCompile(`^/[A-Za-z0-9._/-]{0,255}$`)
)

// PrivCaller abstracts llstack-priv RPC calls for unit testability.
type PrivCaller interface {
	Call(ctx context.Context, op string, args map[string]any) (map[string]any, error)
}

type Service struct {
	st     *store.Store
	priv   PrivCaller
	audit  *audit.Service
	cipher *crypto.Cipher

	mu        sync.Mutex
	deploying map[string]bool
}

func NewService(st *store.Store, priv PrivCaller, au *audit.Service) *Service {
	return &Service{
		st:        st,
		priv:      priv,
		audit:     au,
		deploying: make(map[string]bool),
	}
}

// SetCipher attaches the panel encryption cipher for decrypting stored repo_url credentials.
func (s *Service) SetCipher(c *crypto.Cipher) {
	s.cipher = c
}

func (s *Service) tryStartDeploy(siteID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.deploying == nil {
		s.deploying = make(map[string]bool)
	}
	if s.deploying[siteID] {
		return false
	}
	s.deploying[siteID] = true
	return true
}

func (s *Service) endDeploy(siteID string) {
	s.mu.Lock()
	delete(s.deploying, siteID)
	s.mu.Unlock()
}

// ValidateConfig validates repo_url, branch, and deploy_path against shell injection,
// git flag injection (--upload-pack), file:// local reads, and loopback/metadata SSRF.
func ValidateConfig(repoURL, branch, deployPath string) error {
	repoURL = strings.TrimSpace(repoURL)
	branch = strings.TrimSpace(branch)
	if deployPath == "" {
		deployPath = "/"
	}

	if repoURL == "" || len(repoURL) > 1024 {
		return fmt.Errorf("%w: repo_url is required (max 1024 chars)", ErrInvalidConfig)
	}
	if strings.HasPrefix(repoURL, "-") || strings.ContainsAny(repoURL, " \t\r\n\x00'\"`$;|&<>") {
		return fmt.Errorf("%w: repo_url contains disallowed characters or leading dash", ErrInvalidConfig)
	}

	var host string
	switch {
	case strings.HasPrefix(repoURL, "https://") || strings.HasPrefix(repoURL, "ssh://"):
		u, err := url.Parse(repoURL)
		if err != nil || u.Host == "" || u.Hostname() == "" {
			return fmt.Errorf("%w: malformed repo_url", ErrInvalidConfig)
		}
		if u.Scheme != "https" && u.Scheme != "ssh" {
			return fmt.Errorf("%w: only https://, ssh://, or git@host:path repositories are allowed", ErrInvalidConfig)
		}
		host = u.Hostname()
	case reSCPGitURL.MatchString(repoURL):
		m := reSCPGitURL.FindStringSubmatch(repoURL)
		host = m[1]
	default:
		return fmt.Errorf("%w: only https://, ssh://, or git@host:path repositories are allowed", ErrInvalidConfig)
	}

	if isBlockedGitHost(host) {
		return fmt.Errorf("%w: blocked repository host %q", ErrInvalidConfig, host)
	}

	if branch == "" || !reBranch.MatchString(branch) || strings.Contains(branch, "..") || strings.HasSuffix(branch, "/") || strings.HasSuffix(branch, ".lock") {
		return fmt.Errorf("%w: invalid branch name %q", ErrInvalidConfig, branch)
	}

	if strings.Contains(deployPath, "..") || strings.ContainsAny(deployPath, "\\\x00\r\n") {
		return fmt.Errorf("%w: invalid deploy_path %q", ErrInvalidConfig, deployPath)
	}
	if !strings.HasPrefix(deployPath, "/") {
		deployPath = "/" + deployPath
	}
	if !reDeployPath.MatchString(deployPath) {
		return fmt.Errorf("%w: invalid deploy_path %q", ErrInvalidConfig, deployPath)
	}
	return nil
}

func isBlockedGitHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))
	if h == "" || h == "localhost" || strings.HasSuffix(h, ".localhost") || h == "metadata.google.internal" {
		return true
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		ip = ip.Unmap()
		return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
	}
	// Reject bracketed IPv6 literals or host:port variants if any leaked.
	if stripped, _, err := net.SplitHostPort(h); err == nil {
		if ip, err := netip.ParseAddr(stripped); err == nil {
			ip = ip.Unmap()
			return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
		}
	}
	return false
}

// RedactRepoURL masks any embedded credentials (e.g. https://user:token@github.com/org/repo.git)
// before returning a repo_url in API responses or logs.
func RedactRepoURL(raw string) (redacted string, hasCreds bool) {
	if !strings.HasPrefix(raw, "https://") && !strings.HasPrefix(raw, "ssh://") {
		return raw, false
	}
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return raw, false
	}
	hasCreds = true
	if _, hasPass := u.User.Password(); hasPass {
		u.User = url.UserPassword(u.User.Username(), "***")
	} else {
		u.User = url.User("***")
	}
	return u.String(), true
}

// shellQuote wraps s in POSIX single quotes, escaping embedded single quotes safely.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// Deploy executes a serialized git clone/pull + optional deploy_script under the site's UID.
func (s *Service) Deploy(ctx context.Context, siteID string) error {
	if !s.tryStartDeploy(siteID) {
		return ErrDeployRunning
	}
	defer s.endDeploy(siteID)

	g, err := s.st.GetGitDeployment(ctx, siteID)
	if err != nil {
		return err
	}

	repoURL := g.RepoURL
	if s.cipher != nil && repoURL != "" {
		dec, dErr := s.cipher.DecryptSetting(repoURL)
		if dErr != nil {
			return fmt.Errorf("decrypt git repo_url: %w", dErr)
		}
		repoURL = dec
	}
	if err := ValidateConfig(repoURL, g.Branch, g.DeployPath); err != nil {
		return err
	}

	branchQ := shellQuote(strings.TrimSpace(g.Branch))
	originBranchQ := shellQuote("origin/" + strings.TrimSpace(g.Branch))
	repoQ := shellQuote(strings.TrimSpace(repoURL))

	script := fmt.Sprintf(`set -e
export GIT_TERMINAL_PROMPT=0

if [ -d ".git" ]; then
    echo "Updating repository..."
    git fetch -- origin
    git checkout -- %s
    git reset --hard -- %s
else
    echo "Cloning repository..."
    git clone --branch %s -- %s .
fi

echo "Running deploy script..."
%s
`, branchQ, originBranchQ, branchQ, repoQ, g.DeployScript)

	scriptB64 := base64.StdEncoding.EncodeToString([]byte(script))

	cwd := g.DeployPath
	if cwd == "" {
		cwd = "/"
	}

	_ = s.st.UpdateGitStatus(ctx, siteID, "deploying")

	_, err = s.priv.Call(ctx, "script.op", map[string]any{
		"site":       siteID,
		"cwd":        cwd,
		"script_b64": scriptB64,
	})

	if err != nil {
		_ = s.st.UpdateGitStatus(ctx, siteID, "failed")
		if s.audit != nil {
			s.audit.Write(ctx, audit.Event{
				Action: "git.deploy", Target: siteID, Result: "failed",
			})
		}
		redacted, _ := RedactRepoURL(repoURL)
		errMsg := strings.ReplaceAll(err.Error(), repoURL, redacted)
		return fmt.Errorf("git deploy failed: %s", errMsg)
	}

	_ = s.st.UpdateGitStatus(ctx, siteID, "success")
	if s.audit != nil {
		s.audit.Write(ctx, audit.Event{
			Action: "git.deploy", Target: siteID, Result: "success",
		})
	}
	return nil
}
