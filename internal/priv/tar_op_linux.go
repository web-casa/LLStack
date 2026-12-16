//go:build linux

package priv

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

var reStageName = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,128}$`)

const (
	defaultTarOpMaxFiles = 500_000
	maxTarOpMaxFiles     = 1_000_000
	defaultTarOpMaxBytes = int64(16) << 30
)

type tarOpArgs struct {
	Site      string `json:"site"`
	StageName string `json:"stage_name"`
	MaxFiles  int    `json:"max_files,omitempty"`
	MaxBytes  int64  `json:"max_bytes,omitempty"`
	Gzip      bool   `json:"gzip,omitempty"`
}

func validateTarOpArgs(raw json.RawMessage) (tarOpArgs, error) {
	var a tarOpArgs
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return a, fmt.Errorf("site.tar_op args: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return a, fmt.Errorf("invalid site id %q", a.Site)
	}
	if !reStageName.MatchString(a.StageName) || a.StageName == "." || a.StageName == ".." || strings.Contains(a.StageName, "..") {
		return a, fmt.Errorf("invalid stage_name %q", a.StageName)
	}
	if a.MaxFiles <= 0 {
		a.MaxFiles = defaultTarOpMaxFiles
	}
	if a.MaxFiles > maxTarOpMaxFiles {
		a.MaxFiles = maxTarOpMaxFiles
	}
	if a.MaxBytes <= 0 || a.MaxBytes > defaultTarOpMaxBytes {
		a.MaxBytes = defaultTarOpMaxBytes
	}
	return a, nil
}

func resolvePanelTmpDir(cfg *runtimeCfg) string {
	if cfg != nil && cfg.panelTmpDir != "" {
		return cfg.panelTmpDir
	}
	return "/var/lib/llstack/tmp"
}

// openValidatedStageFile opens stageName strictly inside panelTmpDir using os.OpenRoot
// (preventing symlink traversal) and verifies it is a regular file owned by panelUID.
func openValidatedStageFile(cfg *runtimeCfg, stageName string, flag int) (*os.File, error) {
	tmpDir := resolvePanelTmpDir(cfg)
	root, err := os.OpenRoot(tmpDir)
	if err != nil {
		return nil, fmt.Errorf("open panel tmp root %s: %w", tmpDir, err)
	}
	defer root.Close()

	f, err := root.OpenFile(stageName, flag, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open stage file %s: %w", stageName, err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.New("stage file must be a regular file")
	}
	if cfg != nil && cfg.panelUID > 0 {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != cfg.panelUID {
			_ = f.Close()
			return nil, fmt.Errorf("stage file owner uid %d does not match panel uid %d", st.Uid, cfg.panelUID)
		}
	}
	return f, nil
}

// runSiteTarExtract extracts a validated panel-staged tar (or tar.gz) archive into
// /srv/llstack/sites/<site>/home in a single setuid(www-<site>) worker process confined
// by os.OpenRoot, site cgroup, and PR_SET_NO_NEW_PRIVS.
func runSiteTarExtract(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	args, err := validateTarOpArgs(raw)
	if err != nil {
		return nil, err
	}
	uid, gid, err := lookupSiteUIDGID(args.Site)
	if err != nil {
		return nil, err
	}
	stageFile, err := openValidatedStageFile(cfg, args.StageName, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer stageFile.Close()

	return execTarWorker(ctx, cfg, "tar_extract", args, uid, gid, stageFile, nil)
}

// runSiteTarPack packs /srv/llstack/sites/<site>/home as a gzip-compressed tar archive
// into a panel-staged temp file using a single setuid(www-<site>) worker process confined
// by os.OpenRoot, site cgroup, and PR_SET_NO_NEW_PRIVS.
func runSiteTarPack(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	args, err := validateTarOpArgs(raw)
	if err != nil {
		return nil, err
	}
	uid, gid, err := lookupSiteUIDGID(args.Site)
	if err != nil {
		return nil, err
	}
	stageFile, err := openValidatedStageFile(cfg, args.StageName, os.O_WRONLY|os.O_TRUNC)
	if err != nil {
		return nil, err
	}
	defer stageFile.Close()

	return execTarWorker(ctx, cfg, "tar_pack", args, uid, gid, nil, stageFile)
}

func execTarWorker(ctx context.Context, cfg *runtimeCfg, verb string, args tarOpArgs, uid, gid uint32, stdinFile, outFile *os.File) (map[string]any, error) {
	sitesRoot := "/srv/llstack/sites"
	if cfg != nil && cfg.sitesRoot != "" {
		sitesRoot = cfg.sitesRoot
	}
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	gzipStr := "0"
	if args.Gzip {
		gzipStr = "1"
	}
	argv := []string{
		verb,
		args.Site,
		strconv.Itoa(args.MaxFiles),
		strconv.FormatInt(args.MaxBytes, 10),
		gzipStr,
	}
	cmd := exec.CommandContext(ctx, self, argv...)
	cmd.Env = []string{
		"PATH=/usr/bin:/bin",
		"LANG=C.UTF-8",
		"HOME=" + path.Join(sitesRoot, args.Site, "home"),
		"TMPDIR=" + path.Join(sitesRoot, args.Site, "tmp"),
		"LLSTACK_SITES_ROOT=" + sitesRoot,
		"LLSTACK_FILE_WORKER=1",
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{
			Uid:    uid,
			Gid:    gid,
			Groups: []uint32{},
		},
		Pdeathsig: syscall.SIGTERM,
	}
	if stdinFile != nil {
		cmd.Stdin = stdinFile
	}
	if outFile != nil {
		cmd.ExtraFiles = []*os.File{outFile}
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		var wResp struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		}
		if json.Unmarshal(stdout.Bytes(), &wResp) == nil && wResp.Error != "" {
			return nil, errors.New(wResp.Error)
		}
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("%s worker failed: %s", verb, msg)
	}
	var wResp struct {
		OK    bool           `json:"ok"`
		Data  map[string]any `json:"data"`
		Error string         `json:"error"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &wResp); err != nil {
		return nil, fmt.Errorf("%s worker response parse: %w", verb, err)
	}
	if !wResp.OK {
		return nil, errors.New(wResp.Error)
	}
	return wResp.Data, nil
}

// cleanTarEntryPath rejects any absolute path, NUL/control characters, or raw ".." segment.
func cleanTarEntryPath(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("empty tar entry path")
	}
	for _, r := range raw {
		if r == 0 || r < 0x20 {
			return "", fmt.Errorf("control character in tar path %q", raw)
		}
	}
	if strings.ContainsRune(raw, '\\') {
		return "", fmt.Errorf("backslash in tar path %q", raw)
	}
	trimmed := strings.TrimPrefix(raw, "./")
	if strings.HasPrefix(trimmed, "/") {
		return "", fmt.Errorf("absolute tar entry path rejected: %q", raw)
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == ".." {
			return "", fmt.Errorf("path traversal segment rejected: %q", raw)
		}
	}
	cleaned := path.Clean(trimmed)
	if cleaned == "." || cleaned == "" {
		return ".", nil
	}
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || path.IsAbs(cleaned) {
		return "", fmt.Errorf("unsafe tar entry path: %q", raw)
	}
	return cleaned, nil
}

// doTarExtract runs inside the unprivileged www-<site> worker process.
func (w *fileWorker) doTarExtract(siteID string, maxFiles int, maxBytes int64, isGzip bool, src io.Reader) (map[string]any, error) {
	// llstack-priv.service enforces UMask=0077; inside the isolated www-<site> worker restore 0022
	// so extracted directories (0755) and static assets (0644) remain readable by LiteHTTPD while
	// sensitive files like wp-config.php retain their explicit 0640 mode from the tar header.
	oldMask := syscall.Umask(0o022)
	defer syscall.Umask(oldMask)
	_ = unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
	if maxFiles <= 0 {
		maxFiles = defaultTarOpMaxFiles
	}
	if maxBytes <= 0 {
		maxBytes = defaultTarOpMaxBytes
	}

	root, err := w.openSiteRoot(siteID)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	var trInput io.Reader = src
	var gzr *gzip.Reader
	if isGzip {
		gzr, err = gzip.NewReader(src)
		if err != nil {
			return nil, fmt.Errorf("gzip header: %w", err)
		}
		defer gzr.Close()
		trInput = gzr
	}

	tr := tar.NewReader(trInput)
	files := 0
	var total int64
	restoreDirModes := map[string]os.FileMode{}

	ensureAncestorsWritable := func(relDir string) error {
		if relDir == "" || relDir == "." {
			return nil
		}
		parts := strings.Split(relDir, "/")
		cur := ""
		for _, p := range parts {
			if p == "" || p == "." {
				continue
			}
			if cur == "" {
				cur = p
			} else {
				cur += "/" + p
			}
			info, statErr := root.Lstat(cur)
			if statErr != nil {
				if os.IsNotExist(statErr) {
					return nil
				}
				return fmt.Errorf("lstat parent %s: %w", cur, statErr)
			}
			if info.IsDir() && info.Mode().Perm()&0o700 != 0o700 {
				if _, saved := restoreDirModes[cur]; !saved {
					restoreDirModes[cur] = info.Mode().Perm() & 0o755
				}
				if err := root.Chmod(cur, (info.Mode().Perm()&0o755)|0o700); err != nil {
					return fmt.Errorf("chmod parent %s writable: %w", cur, err)
				}
			}
		}
		return nil
	}

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("tar read: %w", err)
		}
		if hdr.Typeflag == tar.TypeXHeader || hdr.Typeflag == tar.TypeXGlobalHeader ||
			hdr.Typeflag == tar.TypeGNULongName || hdr.Typeflag == tar.TypeGNULongLink {
			continue
		}
		files++
		if files > maxFiles {
			return nil, fmt.Errorf("tar entry count exceeds limit (%d)", maxFiles)
		}
		if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
			return nil, fmt.Errorf("refusing symlink/hardlink in tar stream: %q", hdr.Name)
		}
		if hdr.Mode&0o6000 != 0 {
			return nil, fmt.Errorf("refusing setuid/setgid entry in tar stream: %q", hdr.Name)
		}
		rel, err := cleanTarEntryPath(hdr.Name)
		if err != nil {
			return nil, err
		}
		if rel == "." {
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := ensureAncestorsWritable(rel); err != nil {
				return nil, err
			}
			if err := root.MkdirAll(rel, 0o755); err != nil {
				return nil, fmt.Errorf("mkdir %s: %w", rel, err)
			}
			// Preserve hardened read-only directory modes (e.g. Drupal 0555 sites/default)
			// AFTER all child entries finish extracting.
			dirMode := os.FileMode(hdr.Mode) & 0o755
			if dirMode != 0 && dirMode&0o200 == 0 && dirMode&0o500 == 0o500 {
				restoreDirModes[rel] = dirMode
			}
		case tar.TypeReg, tar.TypeRegA:
			if dir := path.Dir(rel); dir != "." && dir != "" {
				if err := ensureAncestorsWritable(dir); err != nil {
					return nil, err
				}
				if err := root.MkdirAll(dir, 0o755); err != nil {
					return nil, fmt.Errorf("mkdir parent %s: %w", dir, err)
				}
			}
			// Real apps (Drupal vendor/.htaccess & settings.php, hardened WordPress wp-config.php,
			// Git object packs) mark existing files 0444 read-only; temporarily make owner-writable
			// strictly inside os.Root before truncating/overwriting, then re-apply tar header mode.
			if existing, statErr := root.Lstat(rel); statErr == nil && existing.Mode().IsRegular() && existing.Mode().Perm()&0o200 == 0 {
				if err := root.Chmod(rel, (existing.Mode().Perm()&0o755)|0o600); err != nil {
					return nil, fmt.Errorf("chmod %s writable: %w", rel, err)
				}
			}
			mode := os.FileMode(hdr.Mode) & 0o755
			if mode&0o600 == 0 {
				mode = 0o644
			}
			// Never preserve world-writable bit.
			mode &^= 0o002
			f, err := root.OpenFile(rel, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode|0o200)
			if err != nil {
				return nil, fmt.Errorf("open %s: %w", rel, err)
			}
			n, copyErr := io.Copy(f, io.LimitReader(tr, maxBytes-total+1))
			if copyErr == nil {
				_ = f.Chmod(mode)
			}
			closeErr := f.Close()
			if copyErr != nil {
				return nil, fmt.Errorf("write %s: %w", rel, copyErr)
			}
			if closeErr != nil {
				return nil, fmt.Errorf("close %s: %w", rel, closeErr)
			}
			total += n
			if total > maxBytes {
				return nil, fmt.Errorf("extracted bytes exceed limit (%d)", maxBytes)
			}
		default:
			return nil, fmt.Errorf("unsupported tar entry type %d for %q", hdr.Typeflag, hdr.Name)
		}
	}
	// Re-apply read-only directory modes deepest-first so child permissions are never blocked.
	if len(restoreDirModes) > 0 {
		dirs := make([]string, 0, len(restoreDirModes))
		for d := range restoreDirModes {
			dirs = append(dirs, d)
		}
		sort.Slice(dirs, func(i, j int) bool {
			di := strings.Count(dirs[i], "/")
			dj := strings.Count(dirs[j], "/")
			if di != dj {
				return di > dj
			}
			return len(dirs[i]) > len(dirs[j])
		})
		for _, d := range dirs {
			_ = root.Chmod(d, restoreDirModes[d])
		}
	}
	if gzr != nil {
		if err := gzr.Close(); err != nil {
			return nil, fmt.Errorf("gzip close: %w", err)
		}
	}
	return map[string]any{
		"site":  siteID,
		"files": files,
		"bytes": total,
	}, nil
}

// doTarPack runs inside the unprivileged www-<site> worker process and streams a gzip-compressed
// tar of the site's home directory into dst using os.OpenRoot (never following symlinks).
func (w *fileWorker) doTarPack(siteID string, maxFiles int, maxBytes int64, dst io.Writer) (map[string]any, error) {
	_ = unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
	if maxFiles <= 0 {
		maxFiles = defaultTarOpMaxFiles
	}
	if maxBytes <= 0 {
		maxBytes = defaultTarOpMaxBytes
	}

	root, err := w.openSiteRoot(siteID)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	gz := gzip.NewWriter(dst)
	tw := tar.NewWriter(gz)
	closed := false
	defer func() {
		if !closed {
			_ = tw.Close()
			_ = gz.Close()
		}
	}()

	files := 0
	var total int64
	var walk func(relDir string) error
	walk = func(relDir string) error {
		d, err := root.Open(relDir)
		if err != nil {
			return err
		}
		entries, err := d.ReadDir(-1)
		_ = d.Close()
		if err != nil {
			return err
		}
		for _, e := range entries {
			name := e.Name()
			if name == "" || name == "." || name == ".." {
				continue
			}
			var relPath string
			if relDir == "." {
				relPath = name
			} else {
				relPath = relDir + "/" + name
			}
			// Lstat strictly inside os.Root — skip symlinks and special device/socket entries.
			info, err := root.Lstat(relPath)
			if err != nil {
				return err
			}
			mode := info.Mode()
			if mode&os.ModeSymlink != 0 {
				continue
			}
			if !mode.IsDir() && !mode.IsRegular() {
				continue
			}
			files++
			if files > maxFiles {
				return fmt.Errorf("site file count exceeds pack limit (%d)", maxFiles)
			}
			hdr, err := tar.FileInfoHeader(info, "")
			if err != nil {
				return err
			}
			hdr.Name = relPath
			if mode.IsDir() {
				hdr.Name += "/"
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			if mode.IsDir() {
				if err := walk(relPath); err != nil {
					return err
				}
				continue
			}
			f, err := root.Open(relPath)
			if err != nil {
				return err
			}
			n, copyErr := io.Copy(tw, io.LimitReader(f, info.Size()))
			_ = f.Close()
			if copyErr != nil {
				return copyErr
			}
			total += n
			if total > maxBytes {
				return fmt.Errorf("packed bytes exceed limit (%d)", maxBytes)
			}
		}
		return nil
	}

	if err := walk("."); err != nil {
		return nil, err
	}
	closed = true
	if err := tw.Close(); err != nil {
		_ = gz.Close()
		return nil, fmt.Errorf("close tar writer: %w", err)
	}
	if err := gz.Close(); err != nil {
		return nil, fmt.Errorf("close gzip writer: %w", err)
	}
	return map[string]any{
		"site":  siteID,
		"files": files,
		"bytes": total,
	}, nil
}

// Keep fs import referenced on all Go builds.
var _ fs.FileMode
