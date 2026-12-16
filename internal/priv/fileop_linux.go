//go:build linux

package priv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// runFileOp, file.op'u yürütür: yardımcı kendini AYNI binary'nin worker
// modunda, site kullanıcısının kimliğiyle (setuid) yeniden başlatır.
// Worker, site cgroup'una kendini ekler ve doğrulanmış işlemi yapar.
func runFileOp(ctx context.Context, cfg *runtimeCfg, raw json.RawMessage) (map[string]any, error) {
	args, content, err := validateFileOp(raw)
	if err != nil {
		return nil, err
	}

	// Site kullanıcısının UID/GID'i (değişmez: www-<siteID>).
	pu, err := user.Lookup("www-" + args.Site)
	if err != nil {
		return nil, fmt.Errorf("file.op: site kullanıcısı yok: %w", err)
	}
	uid, err1 := strconv.Atoi(pu.Uid)
	gid, err2 := strconv.Atoi(pu.Gid)
	if err1 != nil || err2 != nil {
		return nil, errors2(err1, err2)
	}
	if uid <= 0 || gid <= 0 {
		return nil, errors.New("file.op: refusing uid 0 or gid 0")
	}

	sitesRoot := "/srv/llstack/sites"
	if cfg != nil && cfg.sitesRoot != "" {
		sitesRoot = cfg.sitesRoot
	}
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	// Worker modu ENV ile tetiklenir — argv[0] fiildir. read parçalı akış
	// için offset/limit'i, write ekleme için offset'i konum argümanı taşır.
	argv := append([]string{args.Verb, args.Site}, args.Paths...)
	if args.Verb == "read" || args.Verb == "write" {
		argv = append(argv, strconv.FormatInt(args.Offset, 10))
	}
	if args.Verb == "read" {
		argv = append(argv, strconv.FormatInt(args.Limit, 10))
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
		Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)},
		// Çocuk, yardımcı ölürse ölsün (yetim işlem kalmasın).
		Pdeathsig: syscall.SIGTERM,
	}
	if args.Verb == "write" {
		cmd.Stdin = bytes.NewReader(content)
	}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		combined := stdout.Bytes()
		if stderr.Len() > 0 {
			combined = append(append(combined, '\n'), stderr.Bytes()...)
		}
		return nil, fmt.Errorf("file.op worker: %v: %s", err, truncateOutput(combined))
	}

	var resp struct {
		OK    bool            `json:"ok"`
		Data  json.RawMessage `json:"data"`
		Error string          `json:"error"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil {
		return nil, fmt.Errorf("file.op yanıtı: %w", err)
	}
	if !resp.OK {
		return nil, fmt.Errorf("file.op: %s", resp.Error)
	}
	var data map[string]any
	if len(resp.Data) > 0 {
		if err := json.Unmarshal(resp.Data, &data); err != nil {
			return nil, err
		}
	}
	return data, nil
}

func errors2(e1, e2 error) error {
	if e1 != nil {
		return e1
	}
	return e2
}

// WorkerMain, worker modunun dışa açılan giriş noktası.
func WorkerMain(argv []string) int { return fileWorkerMain(argv) }

// fileWorkerMain, worker modunun giriş noktası (site UID'siyle çalışır).
// Çıktı: tek satır JSON {ok, data?, error?}.
func fileWorkerMain(argv []string) int {
	// Reset inherited llstack-priv UMask=0077 strictly inside the unprivileged www-<site> worker
	// so newly created static files (0644) and directories (0755) remain readable by LiteHTTPD.
	unix.Umask(0o022)

	worker := &fileWorker{sitesRoot: os.Getenv("LLSTACK_SITES_ROOT")}
	if len(argv) < 2 {
		worker.fail("eksik argüman")
		return 1
	}
	verb, siteID := argv[0], argv[1]
	if !reSiteID.MatchString(siteID) {
		worker.fail("geçersiz site kimliği")
		return 1
	}
	paths := argv[2:]
	if len(paths) < 1 {
		worker.fail("eksik yol argümanı")
		return 1
	}

	// Site cgroup'una katıl (delegasyon sayesinde site kullanıcısı yazabilir).
	if err := worker.joinCgroup(siteID); err != nil {
		fmt.Fprintf(os.Stderr, "file.op worker warning: joinCgroup(%s): %v\n", siteID, err)
	}

	var data map[string]any
	var err error
	switch verb {
	case "list":
		data, err = worker.doList(siteID, paths[0])
	case "read":
		var off, lim int64
		if len(paths) > 1 {
			off, _ = strconv.ParseInt(paths[1], 10, 64)
		}
		if len(paths) > 2 {
			lim, _ = strconv.ParseInt(paths[2], 10, 64)
		}
		data, err = worker.doRead(siteID, paths[0], off, lim)
	case "write":
		var off int64
		if len(paths) > 1 {
			off, _ = strconv.ParseInt(paths[1], 10, 64)
		}
		data, err = worker.doWrite(siteID, paths[0], off)
	case "mkdir":
		data, err = worker.doMkdir(siteID, paths[0])
	case "rename":
		if len(paths) < 2 {
			worker.fail("rename için 2 yol gerekli")
			return 1
		}
		data, err = worker.doRename(siteID, paths[0], paths[1])
	case "remove":
		data, err = worker.doRemove(siteID, paths[0])
	case "unlink":
		data, err = worker.doUnlink(siteID, paths[0])
	case "rmdir":
		data, err = worker.doRmdir(siteID, paths[0])
	case "stat":
		data, err = worker.doStat(siteID, paths[0])
	case "symlink":
		if len(paths) < 2 {
			worker.fail("symlink için 2 yol gerekli")
			return 1
		}
		data, err = worker.doSymlink(siteID, paths[0], paths[1])
	case "eval":
		data, err = worker.doEval(siteID, paths[0])
	case "tar_extract":
		maxFiles := defaultTarOpMaxFiles
		maxBytes := defaultTarOpMaxBytes
		isGzip := false
		if len(paths) > 0 {
			if v, pErr := strconv.Atoi(paths[0]); pErr == nil && v > 0 {
				maxFiles = v
			}
		}
		if len(paths) > 1 {
			if v, pErr := strconv.ParseInt(paths[1], 10, 64); pErr == nil && v > 0 {
				maxBytes = v
			}
		}
		if len(paths) > 2 && paths[2] == "1" {
			isGzip = true
		}
		data, err = worker.doTarExtract(siteID, maxFiles, maxBytes, isGzip, os.Stdin)
	case "tar_pack":
		maxFiles := defaultTarOpMaxFiles
		maxBytes := defaultTarOpMaxBytes
		if len(paths) > 0 {
			if v, pErr := strconv.Atoi(paths[0]); pErr == nil && v > 0 {
				maxFiles = v
			}
		}
		if len(paths) > 1 {
			if v, pErr := strconv.ParseInt(paths[1], 10, 64); pErr == nil && v > 0 {
				maxBytes = v
			}
		}
		outFile := os.NewFile(3, "tar-out")
		if outFile == nil {
			err = errors.New("tar_pack missing output fd 3")
		} else {
			data, err = worker.doTarPack(siteID, maxFiles, maxBytes, outFile)
			_ = outFile.Close()
		}
	default:
		err = fmt.Errorf("bilinmeyen fiil: %q", verb)
	}
	if err != nil {
		worker.fail(err.Error())
		return 1
	}
	worker.ok(data)
	return 0
}

type fileWorker struct {
	sitesRoot string // defaults to "/srv/llstack/sites" when empty
}

func (w *fileWorker) siteHome(siteID string) string {
	base := w.sitesRoot
	if base == "" {
		base = "/srv/llstack/sites"
	}
	return path.Join(base, siteID, "home")
}

func (w *fileWorker) openSiteRoot(siteID string) (*os.Root, error) {
	if !reSiteID.MatchString(siteID) {
		return nil, errors.New("geçersiz site kimliği")
	}
	return os.OpenRoot(w.siteHome(siteID))
}

// cleanRootRel validates and normalizes a path strictly inside an os.Root.
func cleanRootRel(rel string) (string, error) {
	for _, r := range rel {
		if r == 0 || r < 0x20 {
			return "", errors.New("geçersiz yol")
		}
	}
	if path.IsAbs(rel) {
		return "", errors.New("mutlak yol yasak")
	}
	clean := path.Clean(rel)
	if clean == ".." || strings.HasPrefix(clean, "../") {
		return "", errors.New("site root dışına erişim engellendi")
	}
	if clean == "" {
		clean = "."
	}
	return clean, nil
}

func (w *fileWorker) ok(data map[string]any) {
	json.NewEncoder(os.Stdout).Encode(map[string]any{"ok": true, "data": data})
}

func (w *fileWorker) fail(msg string) {
	json.NewEncoder(os.Stdout).Encode(map[string]any{"ok": false, "error": msg})
}

// joinCgroup attaches the worker PID to the site's cgroup (best-effort; UID
// credential separation remains mandatory even if cgroup is delegated to systemd).
func (w *fileWorker) joinCgroup(siteID string) error {
	pid := strconv.Itoa(os.Getpid())
	procs := path.Join(siteSliceCgroupDir(siteID), "cgroup.procs")
	if err := os.WriteFile(procs, []byte(pid), 0o644); err != nil {
		legacy := fmt.Sprintf("/sys/fs/cgroup/llstack/sites/%s/cgroup.procs", siteID)
		if err2 := os.WriteFile(legacy, []byte(pid), 0o644); err2 != nil {
			return fmt.Errorf("systemd=%v legacy=%v", err, err2)
		}
	}
	return nil
}

// resolveRel validates a relative path inside siteHome (used by ScriptWorkerMain).
func (w *fileWorker) resolveRel(siteID, rel string) (string, error) {
	return resolveWorker(evalSymlinks, w.siteHome(siteID), rel)
}

// resolveWorker normalizes, rejects "..", resolves symlinks, and enforces siteHome containment.
func resolveWorker(canon func(string) (string, error), siteHome, rel string) (string, error) {
	clean, err := cleanRootRel(rel)
	if err != nil {
		return "", err
	}
	full := path.Join(siteHome, clean)
	resolved, err := canon(full)
	if err != nil {
		missing := ""
		cur := full
		for {
			if _, err2 := canon(cur); err2 == nil {
				break
			}
			parent := path.Dir(cur)
			if parent == cur {
				return "", errors.New("yol çözümlenemedi")
			}
			missing = path.Join(path.Base(cur), missing)
			cur = parent
		}
		base, err := canon(cur)
		if err != nil {
			return "", err
		}
		resolved = path.Join(base, path.Clean(missing))
	}
	root := path.Clean(siteHome)
	if resolved != root && !strings.HasPrefix(resolved, root+"/") {
		return "", errors.New("site root dışına erişim engellendi")
	}
	return resolved, nil
}

func evalSymlinks(p string) (string, error) {
	resolved, err := filepathEval(p)
	if err != nil {
		return "", err
	}
	return resolved, nil
}

func (w *fileWorker) doList(siteID, rel string) (map[string]any, error) {
	clean, err := cleanRootRel(rel)
	if err != nil {
		return nil, err
	}
	root, err := w.openSiteRoot(siteID)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	f, err := root.Open(clean)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	entries, err := f.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, map[string]any{
			"name": e.Name(), "size": info.Size(), "mode": int64(info.Mode()),
			"is_dir": info.IsDir(), "mtime": info.ModTime().UTC().Format(time.RFC3339Nano),
		})
	}
	return map[string]any{"entries": out}, nil
}

func (w *fileWorker) doRead(siteID, rel string, offset, limit int64) (map[string]any, error) {
	clean, err := cleanRootRel(rel)
	if err != nil {
		return nil, err
	}
	root, err := w.openSiteRoot(siteID)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	// Reject non-regular files (FIFOs, sockets, devices) before open to avoid blocking worker.
	if st, err := root.Stat(clean); err != nil {
		return nil, err
	} else if !st.Mode().IsRegular() {
		return nil, errors.New("refusing to read non-regular file")
	}
	f, err := root.Open(clean)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fst, err := f.Stat(); err != nil {
		return nil, err
	} else if !fst.Mode().IsRegular() {
		return nil, errors.New("refusing to read non-regular file")
	}
	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return nil, err
		}
	}
	if limit <= 0 || limit > fileOpContentLimit {
		limit = fileOpContentLimit
	}
	b, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil {
		return nil, err
	}
	return map[string]any{"content_b64": b64Encode(b)}, nil
}

func (w *fileWorker) doWrite(siteID, rel string, offset int64) (map[string]any, error) {
	b, err := ioReadAllLimit(os.Stdin, fileOpContentLimit)
	if err != nil {
		return nil, err
	}
	return w.doWriteBytes(siteID, rel, offset, b)
}

func (w *fileWorker) doWriteBytes(siteID, rel string, offset int64, b []byte) (map[string]any, error) {
	clean, err := cleanRootRel(rel)
	if err != nil {
		return nil, err
	}
	if clean == "." {
		return nil, errors.New("site root üzerine dosya yazılamaz")
	}
	root, err := w.openSiteRoot(siteID)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	if offset > 0 {
		// Open parent directory via os.Root, then open leaf directly with kernel O_NOFOLLOW|O_NONBLOCK
		// via Openat to eliminate both Lstat->OpenFile TOCTOU and FIFO blocking.
		dir := path.Dir(clean)
		base := path.Base(clean)
		parent, err := root.Open(dir)
		if err != nil {
			return nil, err
		}
		defer parent.Close()
		fd, err := unix.Openat(int(parent.Fd()), base, unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			if errors.Is(err, syscall.ELOOP) {
				return nil, errors.New("refusing to write over symlink")
			}
			return nil, err
		}
		f := os.NewFile(uintptr(fd), clean)
		defer f.Close()
		if fst, err := f.Stat(); err != nil {
			return nil, err
		} else if !fst.Mode().IsRegular() {
			return nil, errors.New("refusing to write non-regular file")
		}
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return nil, err
		}
		if _, err := f.Write(b); err != nil {
			return nil, err
		}
		return map[string]any{"size": len(b)}, nil
	}

	// Refuse writing over a symlink (especially dangling symlinks) by checking Lstat
	// AND atomically creating a temp file inside the parent directory via os.Root.
	if fi, err := root.Lstat(clean); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("refusing to write over symlink")
	}
	dir := path.Dir(clean)
	if dir != "." {
		if err := root.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
	}
	tmpRel := path.Join(dir, fmt.Sprintf(".llstack-tmp-%d-%d", os.Getpid(), time.Now().UnixNano()))
	f, err := root.OpenFile(tmpRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0o644); err != nil {
		f.Close()
		_ = root.Remove(tmpRel)
		return nil, err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		_ = root.Remove(tmpRel)
		return nil, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		_ = root.Remove(tmpRel)
		return nil, err
	}
	if err := f.Close(); err != nil {
		_ = root.Remove(tmpRel)
		return nil, err
	}
	if err := root.Rename(tmpRel, clean); err != nil {
		_ = root.Remove(tmpRel)
		return nil, err
	}
	return map[string]any{"size": len(b)}, nil
}

func (w *fileWorker) doMkdir(siteID, rel string) (map[string]any, error) {
	clean, err := cleanRootRel(rel)
	if err != nil {
		return nil, err
	}
	root, err := w.openSiteRoot(siteID)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return nil, root.MkdirAll(clean, 0o755)
}

func (w *fileWorker) doRename(siteID, from, to string) (map[string]any, error) {
	cleanFrom, err := cleanRootRel(from)
	if err != nil {
		return nil, err
	}
	cleanTo, err := cleanRootRel(to)
	if err != nil {
		return nil, err
	}
	if cleanFrom == "." || cleanTo == "." {
		return nil, errors.New("site root yeniden adlandırılamaz")
	}
	root, err := w.openSiteRoot(siteID)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return nil, root.Rename(cleanFrom, cleanTo)
}

func (w *fileWorker) doRemove(siteID, rel string) (map[string]any, error) {
	clean, err := cleanRootRel(rel)
	if err != nil {
		return nil, err
	}
	if clean == "." {
		return nil, fmt.Errorf("site root silinemez")
	}
	root, err := w.openSiteRoot(siteID)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return nil, root.RemoveAll(clean)
}

// doUnlink removes a single non-directory entry via kernel unlinkat (strictly non-recursive).
func (w *fileWorker) doUnlink(siteID, rel string) (map[string]any, error) {
	clean, err := cleanRootRel(rel)
	if err != nil {
		return nil, err
	}
	if clean == "." {
		return nil, errors.New("site root silinemez")
	}
	root, err := w.openSiteRoot(siteID)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	parent, err := root.Open(path.Dir(clean))
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	if err := unix.Unlinkat(int(parent.Fd()), path.Base(clean), 0); err != nil {
		return nil, &os.PathError{Op: "unlink", Path: clean, Err: err}
	}
	return nil, nil
}

// doRmdir removes a single empty directory via kernel unlinkat(AT_REMOVEDIR) (strictly non-recursive).
func (w *fileWorker) doRmdir(siteID, rel string) (map[string]any, error) {
	clean, err := cleanRootRel(rel)
	if err != nil {
		return nil, err
	}
	if clean == "." {
		return nil, errors.New("site root silinemez")
	}
	root, err := w.openSiteRoot(siteID)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	parent, err := root.Open(path.Dir(clean))
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	if err := unix.Unlinkat(int(parent.Fd()), path.Base(clean), unix.AT_REMOVEDIR); err != nil {
		return nil, &os.PathError{Op: "rmdir", Path: clean, Err: err}
	}
	return nil, nil
}

func (w *fileWorker) doStat(siteID, rel string) (map[string]any, error) {
	clean, err := cleanRootRel(rel)
	if err != nil {
		return nil, err
	}
	root, err := w.openSiteRoot(siteID)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	st, err := root.Stat(clean)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"name": st.Name(), "size": st.Size(), "mode": int64(st.Mode()),
		"is_dir": st.IsDir(), "mtime": st.ModTime().UTC().Format(time.RFC3339Nano),
	}, nil
}

func (w *fileWorker) doSymlink(siteID, target, link string) (map[string]any, error) {
	cleanTarget, err := cleanRootRel(target)
	if err != nil {
		return nil, err
	}
	cleanLink, err := cleanRootRel(link)
	if err != nil {
		return nil, err
	}
	if cleanLink == "." {
		return nil, errors.New("site root symlink olamaz")
	}
	root, err := w.openSiteRoot(siteID)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	// Verify target resolves inside siteHome and compute a link-directory-relative
	// target so os.Root containment and subdirectory symlinks both work accurately.
	if _, err := w.resolveRel(siteID, cleanTarget); err != nil {
		return nil, err
	}
	linkDir := path.Dir(cleanLink)
	relTarget, err := filepath.Rel(filepath.FromSlash(linkDir), filepath.FromSlash(cleanTarget))
	if err != nil {
		return nil, err
	}
	relTarget = filepath.ToSlash(relTarget)
	if filepath.IsAbs(relTarget) || strings.HasPrefix(relTarget, "/") {
		return nil, errors.New("refusing absolute symlink target")
	}
	return nil, root.Symlink(relTarget, cleanLink)
}

func (w *fileWorker) doEval(siteID, rel string) (map[string]any, error) {
	clean, err := cleanRootRel(rel)
	if err != nil {
		return nil, err
	}
	root, err := w.openSiteRoot(siteID)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if _, err := root.Stat(clean); err != nil {
		return nil, err
	}
	abs, err := w.resolveRel(siteID, clean)
	if err != nil {
		return nil, err
	}
	return map[string]any{"path": abs}, nil
}
