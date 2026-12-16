package priv

import (
	"fmt"
	"os"
	"path"
	"strconv"
	"strings"
)

// QuotaFSInfo describes the filesystem and mount-option quota readiness for a path.
type QuotaFSInfo struct {
	TargetPath string `json:"target_path"`
	MountPoint string `json:"mount_point"`
	FSType     string `json:"fs_type"`
	Backend    string `json:"backend"`    // "xfs_quota" | "setquota" | "unsupported"
	QuotaMode  string `json:"quota_mode"` // "uquota" | "prjquota" | "usrquota" | "none"
	Available  bool   `json:"available"`
	Reason     string `json:"reason,omitempty"`
	Guidance   string `json:"guidance,omitempty"`
}

// detectQuotaFS inspects /proc/self/mountinfo to determine whether targetPath resides
// on XFS or ext4 and whether user/project quota mount options are active.
// LLStack never auto-edits /etc/fstab; when disabled it reports actionable guidance.
func detectQuotaFS(targetPath string) QuotaFSInfo {
	if targetPath == "" {
		targetPath = "/"
	}
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return QuotaFSInfo{
			TargetPath: targetPath,
			MountPoint: targetPath,
			FSType:     "unknown",
			Backend:    "setquota",
			QuotaMode:  "none",
			Available:  false,
			Reason:     fmt.Sprintf("cannot read /proc/self/mountinfo: %v", err),
		}
	}
	return parseMountInfoForQuota(string(b), targetPath)
}

// parseMountInfoForQuota parses Linux /proc/self/mountinfo and selects the deepest
// matching mount point for targetPath.
func parseMountInfoForQuota(mountinfo, targetPath string) QuotaFSInfo {
	cleanTarget := path.Clean("/" + strings.TrimPrefix(targetPath, "/"))
	bestMount := ""
	bestFS := ""
	bestOpts := ""

	for _, line := range strings.Split(mountinfo, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		sep := strings.Index(line, " - ")
		if sep < 0 {
			continue
		}
		left := strings.Fields(line[:sep])
		right := strings.Fields(line[sep+3:])
		if len(left) < 6 || len(right) < 3 {
			continue
		}
		mnt := unescapeMountPath(left[4])
		mntOpts := left[5]
		fsType := right[0]
		superOpts := right[2]

		if mnt == "/" || cleanTarget == mnt || strings.HasPrefix(cleanTarget, strings.TrimRight(mnt, "/")+"/") {
			if len(mnt) > len(bestMount) {
				bestMount = mnt
				bestFS = fsType
				bestOpts = mntOpts + "," + superOpts
			}
		}
	}

	if bestMount == "" {
		return QuotaFSInfo{
			TargetPath: cleanTarget,
			MountPoint: cleanTarget,
			FSType:     "unknown",
			Backend:    "unsupported",
			QuotaMode:  "none",
			Available:  false,
			Reason:     "mount point not found in /proc/self/mountinfo",
		}
	}

	opts := map[string]bool{}
	for _, tok := range strings.Split(bestOpts, ",") {
		k, _, _ := strings.Cut(strings.TrimSpace(tok), "=")
		if k != "" {
			opts[k] = true
		}
	}

	info := QuotaFSInfo{
		TargetPath: cleanTarget,
		MountPoint: bestMount,
		FSType:     bestFS,
	}

	switch bestFS {
	case "xfs":
		info.Backend = "xfs_quota"
		switch {
		case opts["noquota"]:
			info.QuotaMode = "none"
			info.Available = false
			info.Reason = "XFS mounted with noquota"
			info.Guidance = "Remove noquota, add uquota to /etc/fstab (or rootflags=uquota for /) and reboot/remount."
		case opts["uquota"] || opts["usrquota"] || opts["quota"] || opts["uqnoenforce"]:
			info.QuotaMode = "uquota"
			info.Available = true
		case opts["prjquota"] || opts["pquota"]:
			info.QuotaMode = "prjquota"
			info.Available = false
			info.Reason = "XFS has prjquota only; per-user site quota requires uquota"
			info.Guidance = "Add uquota alongside prjquota in /etc/fstab (or rootflags=uquota,prjquota) and remount/reboot."
		default:
			info.QuotaMode = "none"
			info.Available = false
			info.Reason = "XFS user quota mount option (uquota) is not enabled"
			info.Guidance = "Add uquota to /etc/fstab for " + bestMount + " (or kernel rootflags=uquota) and remount/reboot; LLStack does not auto-edit /etc/fstab."
		}
	case "ext4", "ext3":
		info.Backend = "setquota"
		if opts["usrquota"] || opts["quota"] || opts["usrjquota"] {
			info.QuotaMode = "usrquota"
			info.Available = true
		} else {
			info.QuotaMode = "none"
			info.Available = false
			info.Reason = bestFS + " user quota mount option (usrquota) is not enabled"
			info.Guidance = "Add usrquota to /etc/fstab for " + bestMount + ", remount, and run quotacheck -cum " + bestMount + " && quotaon " + bestMount + "; LLStack does not auto-edit /etc/fstab."
		}
	default:
		info.Backend = "unsupported"
		info.QuotaMode = "none"
		info.Available = false
		info.Reason = fmt.Sprintf("filesystem %q on %s does not support LLStack managed quotas", bestFS, bestMount)
	}
	return info
}

func unescapeMountPath(s string) string {
	r := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	return r.Replace(s)
}

// parseXFSQuotaSingleRow parses one single-metric `xfs_quota -x -c "quota -u -N -b <user>"`
// or `quota -u -N -i <user>` output row (`<dev> <used> <soft> <hard> <warn> <grace>`).
// xfs_quota outputs 1 KiB blocks by default when -h is NOT passed.
func parseXFSQuotaSingleRow(out string) (used, hard uint64, err error) {
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "Disk quotas") || strings.HasPrefix(l, "Filesystem") {
			continue
		}
		f := strings.Fields(l)
		if len(f) < 4 {
			return 0, 0, fmt.Errorf("malformed xfs_quota row: %q", l)
		}
		u, err1 := strconv.ParseUint(f[1], 10, 64)
		h, err2 := strconv.ParseUint(f[3], 10, 64)
		if err1 != nil || err2 != nil {
			return 0, 0, fmt.Errorf("non-numeric xfs_quota row: %q", l)
		}
		return u, h, nil
	}
	return 0, 0, fmt.Errorf("empty xfs_quota output")
}

// parseXFSQuotaOutput parses combined block+inode outputs; both block and inode rows
// MUST be present and valid (never silently returning 0 for missing inode data).
func parseXFSQuotaOutput(blockOut, inodeOut string) (hardBlocks, usedBlocks, hardInodes, usedInodes uint64, err error) {
	ub, hb, err := parseXFSQuotaSingleRow(blockOut)
	if err != nil {
		return 0, 0, 0, 0, fmt.Errorf("xfs_quota blocks: %w", err)
	}
	ui, hi, err := parseXFSQuotaSingleRow(inodeOut)
	if err != nil {
		return 0, 0, 0, 0, fmt.Errorf("xfs_quota inodes: %w", err)
	}
	return hb, ub, hi, ui, nil
}
