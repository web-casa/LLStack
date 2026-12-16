//go:build !linux

package priv

import "errors"

type quotaUsage struct {
	HardBlocks uint64
	UsedBlocks uint64
	HardInodes uint64
	UsedInodes uint64
}

func readQuota(_ QuotaFSInfo, _ string, _ uint32) (quotaUsage, error) {
	return quotaUsage{}, errors.New("quota is only supported on Linux")
}
