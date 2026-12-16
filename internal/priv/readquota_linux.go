//go:build linux

package priv

import (
	"context"
	"fmt"
	"os/exec"
	"syscall"
	"time"
	"unsafe"
)

// qGetQuota: Linux <sys/quota.h> Q_GETQUOTA command code.
const qGetQuota = 0x800007

// dqblk mirrors Linux 64-bit struct dqblk (8 × uint64, 64 bytes).
type dqblk struct {
	bhardlimit uint64
	bsoftlimit uint64
	curspace   uint64
	ihardlimit uint64
	isoftlimit uint64
	curinodes  uint64
	btime      uint64
	itime      uint64
}

// quotaUsage captures both configured hard limits and live usage for a site user.
type quotaUsage struct {
	HardBlocks uint64 // 1 KiB blocks
	UsedBlocks uint64 // 1 KiB blocks
	HardInodes uint64
	UsedInodes uint64
}

// readQuota reads hard limits and live usage via xfs_quota (XFS) or SYS_QUOTACTL (ext4).
func readQuota(fsInfo QuotaFSInfo, username string, uid uint32) (quotaUsage, error) {
	if !fsInfo.Available {
		return quotaUsage{}, fmt.Errorf("%s", fsInfo.Reason)
	}
	if fsInfo.Backend == "xfs_quota" {
		xfsBin, ok := binPaths["xfs_quota"]
		if !ok {
			return quotaUsage{}, fmt.Errorf("xfs_quota binary not allowlisted")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		blockOut, err := exec.CommandContext(ctx, xfsBin, "-x", "-c", fmt.Sprintf("quota -u -N -b %s", username), fsInfo.MountPoint).CombinedOutput()
		if err != nil {
			return quotaUsage{}, fmt.Errorf("xfs_quota blocks read: %w (%s)", err, truncateOutput(blockOut))
		}
		inodeOut, err := exec.CommandContext(ctx, xfsBin, "-x", "-c", fmt.Sprintf("quota -u -N -i %s", username), fsInfo.MountPoint).CombinedOutput()
		if err != nil {
			return quotaUsage{}, fmt.Errorf("xfs_quota inodes read: %w (%s)", err, truncateOutput(inodeOut))
		}
		hb, ub, hi, ui, err := parseXFSQuotaOutput(string(blockOut), string(inodeOut))
		if err != nil {
			return quotaUsage{}, err
		}
		return quotaUsage{HardBlocks: hb, UsedBlocks: ub, HardInodes: hi, UsedInodes: ui}, nil
	}

	p, err := syscall.BytePtrFromString(fsInfo.MountPoint)
	if err != nil {
		return quotaUsage{}, err
	}
	var dq dqblk
	_, _, errno := syscall.Syscall6(syscall.SYS_QUOTACTL,
		qGetQuota,
		uintptr(unsafe.Pointer(p)),
		uintptr(uid),
		uintptr(unsafe.Pointer(&dq)),
		0, 0)
	if errno != 0 {
		return quotaUsage{}, errno
	}
	return quotaUsage{
		HardBlocks: dq.bhardlimit,
		UsedBlocks: dq.curspace / 1024,
		HardInodes: dq.ihardlimit,
		UsedInodes: dq.curinodes,
	}, nil
}
