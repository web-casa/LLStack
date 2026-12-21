//go:build linux

package priv

import (
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type rtFileIdentity struct {
	ino   uint64
	size  int64
	mtime time.Time
}

type rtFileResult int

const (
	rtFileOK rtFileResult = iota
	rtFileStale
	rtFileIncomplete
	rtFileRejected
)

func isSystemRTReportDir(dir string) bool {
	clean := filepath.Clean(dir)
	if clean == filepath.Clean(DefaultRTReportDir) {
		return true
	}
	for _, fb := range defaultSHMRTReportDirs {
		if clean == filepath.Clean(fb) {
			return true
		}
	}
	return false
}

func allowedRTReportUIDs(confPath string) map[uint32]bool {
	allowed := map[uint32]bool{0: true}
	id := detectOLSIdentity(confPath)
	for _, name := range []string{id.MasterUser, id.WorkerUser} {
		if name == "" {
			continue
		}
		if u, err := user.Lookup(name); err == nil {
			if uid, perr := strconv.ParseUint(u.Uid, 10, 32); perr == nil {
				allowed[uint32(uid)] = true
			}
		}
	}
	return allowed
}

func rtReportUIDAllowed(info os.FileInfo, allowed map[uint32]bool) bool {
	if len(allowed) == 0 {
		return true
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return allowed[st.Uid]
}

// ReadRTReport safely reads and aggregates .rtreport and .rtreport.<digits> files
// from dir (defaulting to /tmp/lshttpd -> /dev/shm/ols/status -> /dev/shm/lsws/status)
// using os.OpenRoot confinement, O_NOFOLLOW, regular/nlink=1 checks, pre/post
// (ino, size, mtime) double-checks, 30s staleness cutoff, and EOF sentinel validation.
func ReadRTReport(dir string) (RTReportSnapshot, error) {
	return readRTReportWithFallback(dir, defaultSHMRTReportDirs, time.Now)
}

func readRTReportWithFallback(dir string, fallbackDirs []string, nowFn func() time.Time) (RTReportSnapshot, error) {
	trimmed := strings.TrimSpace(dir)
	useFallback := trimmed == "" || trimmed == DefaultRTReportDir
	if trimmed == "" {
		trimmed = DefaultRTReportDir
	}
	snap, err := readRTReportFromDir(trimmed, nowFn)
	if !useFallback || len(fallbackDirs) == 0 {
		return snap, err
	}
	if err == nil && snap.WorkerFiles > 0 {
		return snap, nil
	}
	for _, cand := range fallbackDirs {
		fbSnap, fbErr := readRTReportFromDir(cand, nowFn)
		if fbErr == nil && fbSnap.WorkerFiles > 0 {
			return fbSnap, nil
		}
		if fbErr == nil && (fbSnap.StaleFiles > 0 || fbSnap.IncompleteFiles > 0) && snap.WorkerFiles == 0 {
			snap = fbSnap
			err = nil
		}
	}
	return snap, err
}

func readRTReportFromDir(dir string, nowFn func() time.Time) (RTReportSnapshot, error) {
	now := nowFn().UTC()
	snap := RTReportSnapshot{
		Available:   false,
		Status:      "unavailable",
		Sampled:     true,
		CollectedAt: now,
		VHostRates:  []RTReqRate{},
		ExtApps:     []RTExtApp{},
	}

	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return snap, fmt.Errorf("%w: %w", ErrRTReportUnavailable, err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return snap, fmt.Errorf("%w: %s is not a real directory", ErrRTReportUnavailable, dir)
	}
	if dirInfo.Mode().Perm()&0o002 != 0 {
		return snap, fmt.Errorf("%w: %s must not be world-writable", ErrRTReportUnavailable, dir)
	}

	var allowedUIDs map[uint32]bool
	if os.Geteuid() == 0 && isSystemRTReportDir(dir) {
		allowedUIDs = allowedRTReportUIDs(defaultOLSConfPath)
		if !rtReportUIDAllowed(dirInfo, allowedUIDs) {
			return snap, fmt.Errorf("%w: %s has untrusted owner", ErrRTReportUnavailable, dir)
		}
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return snap, fmt.Errorf("%w: %w", ErrRTReportUnavailable, err)
	}
	defer func() { _ = root.Close() }()

	candidates, truncated, err := listRTReportCandidates(dir)
	if err != nil {
		return snap, fmt.Errorf("%w: %w", ErrRTReportUnavailable, err)
	}
	snap.TruncatedFiles = truncated

	vhostAgg := make(map[string]RTReqRate)
	extAgg := make(map[extAppKey]RTExtApp)
	var bestUptimeSecs int64 = -1

	for _, name := range candidates {
		data, status := readConsistentRTFile(root, name, now, allowedUIDs)
		switch status {
		case rtFileStale:
			snap.StaleFiles++
			continue
		case rtFileIncomplete:
			snap.IncompleteFiles++
			continue
		case rtFileRejected:
			continue
		}
		if !hasEOFSentinel(data) {
			snap.IncompleteFiles++
			continue
		}
		parsed := parseRTReport(data)
		snap.WorkerFiles++
		mergeParsedReport(&snap, parsed, vhostAgg, extAgg, &bestUptimeSecs)
	}

	finalizeRTReportAggregates(&snap, vhostAgg, extAgg)
	if snap.WorkerFiles > 0 {
		snap.Available = true
		snap.Status = "ok"
	}
	return snap, nil
}

func listRTReportCandidates(dir string) ([]string, bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, false, err
	}
	var files []string
	for _, ent := range entries {
		if isRTReportName(ent.Name()) {
			files = append(files, ent.Name())
		}
	}
	sort.Slice(files, func(i, j int) bool {
		return compareRTNames(files[i], files[j])
	})
	if len(files) > MaxRTReportFiles {
		return files[:MaxRTReportFiles], true, nil
	}
	return files, false, nil
}

func readConsistentRTFile(root *os.Root, name string, now time.Time, allowedUIDs map[uint32]bool) ([]byte, rtFileResult) {
	for attempt := 0; attempt < 2; attempt++ {
		data, status, retry := readRTFileAttempt(root, name, now, allowedUIDs)
		if !retry {
			return data, status
		}
	}
	return nil, rtFileStale
}

func readRTFileAttempt(root *os.Root, name string, now time.Time, allowedUIDs map[uint32]bool) ([]byte, rtFileResult, bool) {
	f, err := root.OpenFile(name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, rtFileRejected, false
	}
	defer func() { _ = f.Close() }()

	info1, err := f.Stat()
	if err != nil {
		return nil, rtFileRejected, false
	}
	id1, ok := regularRTFileIdentity(info1)
	if !ok || info1.Size() > MaxRTReportBytes {
		return nil, rtFileRejected, false
	}
	if !rtReportUIDAllowed(info1, allowedUIDs) {
		return nil, rtFileRejected, false
	}
	if now.Sub(info1.ModTime()) > RTReportStaleAge {
		return nil, rtFileStale, false
	}

	raw, err := io.ReadAll(io.LimitReader(f, MaxRTReportBytes+1))
	if err != nil || int64(len(raw)) > MaxRTReportBytes {
		return nil, rtFileRejected, false
	}

	info2, err := root.Lstat(name)
	if err != nil {
		return nil, rtFileStale, true
	}
	id2, ok := regularRTFileIdentity(info2)
	if !ok {
		return nil, rtFileRejected, false
	}
	if !rtReportUIDAllowed(info2, allowedUIDs) {
		return nil, rtFileRejected, false
	}
	fInfo2, err := f.Stat()
	if err != nil {
		return nil, rtFileStale, true
	}
	idF2, ok := regularRTFileIdentity(fInfo2)
	if !ok {
		return nil, rtFileRejected, false
	}
	if id1 != id2 || id1 != idF2 {
		return nil, rtFileStale, true
	}
	return raw, rtFileOK, false
}

func regularRTFileIdentity(info os.FileInfo) (rtFileIdentity, bool) {
	if !info.Mode().IsRegular() {
		return rtFileIdentity{}, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink != 1 {
		return rtFileIdentity{}, false
	}
	return rtFileIdentity{
		ino:   st.Ino,
		size:  info.Size(),
		mtime: info.ModTime(),
	}, true
}
