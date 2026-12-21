//go:build linux

package priv

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sync/atomic"
	"syscall"
	"unsafe"
)

// ReadLitehttpdMetricsSHM safely reads LHTM v1 using O_RDONLY|O_NOFOLLOW|O_NONBLOCK
// and 3-attempt double-read torn-read verification without unsafe code.
// Status is one of "ok", "unavailable", "invalid", or "torn_read".
func ReadLitehttpdMetricsSHM(path string) (SHMMetrics, string, error) {
	if path == "" {
		path = litehttpdMetricsShmPath
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) {
			return SHMMetrics{}, "unavailable", ErrShmUnavailable
		}
		return SHMMetrics{}, "unavailable", fmt.Errorf("%w: %w", ErrShmUnavailable, err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return SHMMetrics{}, "unavailable", fmt.Errorf("%w: %w", ErrShmUnavailable, err)
	}
	if !info.Mode().IsRegular() || info.Size() != MetricsStructSize {
		return SHMMetrics{}, "invalid", ErrShmInvalid
	}

	var buf1, buf2 [MetricsStructSize]byte
	for attempt := 0; attempt < 3; attempt++ {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return SHMMetrics{}, "unavailable", err
		}
		if _, err := io.ReadFull(f, buf1[:]); err != nil {
			return SHMMetrics{}, "unavailable", err
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return SHMMetrics{}, "unavailable", err
		}
		if _, err := io.ReadFull(f, buf2[:]); err != nil {
			return SHMMetrics{}, "unavailable", err
		}
		m1, err := decodeLitehttpdSHMPage(buf1[:])
		if err != nil {
			return SHMMetrics{}, "invalid", err
		}
		m2, err := decodeLitehttpdSHMPage(buf2[:])
		if err != nil {
			return SHMMetrics{}, "invalid", err
		}
		if consistentSHMSnapshot(m1, m2) {
			return m2, "ok", nil
		}
	}
	return SHMMetrics{}, "torn_read", ErrShmTornRead
}

// BumpLitehttpdPolicyEpoch atomically increments CL9 policy_epoch (offset 576)
// inside an existing MAP_SHARED LHTM v1 page advertising FeatCL9.
//
// Status is strictly one of:
//   - "bumped": incremented policy_epoch successfully
//   - "unsupported_legacy": SHM file absent (ENOENT) or page lacks FeatCL9
//   - "error": permission denied, invalid/corrupt header/size/nlink, or mmap error
//
// unsafe.Pointer is strictly isolated to this single aligned uint64 atomic add.
func BumpLitehttpdPolicyEpoch(shmPath string) (uint64, string, error) {
	if shmPath == "" {
		shmPath = litehttpdMetricsShmPath
	}
	fd, err := syscall.Open(shmPath, syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) || errors.Is(err, os.ErrNotExist) {
			return 0, "unsupported_legacy", nil
		}
		return 0, "error", fmt.Errorf("open metrics shm %s: %w", shmPath, err)
	}
	defer func() { _ = syscall.Close(fd) }()

	var st syscall.Stat_t
	if ferr := syscall.Fstat(fd, &st); ferr != nil {
		return 0, "error", fmt.Errorf("fstat metrics shm %s: %w", shmPath, ferr)
	}
	if (st.Mode&syscall.S_IFMT) != syscall.S_IFREG || st.Size != MetricsStructSize || st.Nlink != 1 {
		return 0, "error", ErrShmInvalid
	}

	page, err := syscall.Mmap(fd, 0, MetricsStructSize, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	if err != nil {
		return 0, "error", fmt.Errorf("mmap metrics shm %s: %w", shmPath, err)
	}
	defer func() { _ = syscall.Munmap(page) }()

	magic := binary.LittleEndian.Uint32(page[0:4])
	version := binary.LittleEndian.Uint32(page[4:8])
	structSize := binary.LittleEndian.Uint32(page[8:12])
	if magic != MetricsMagic || version != MetricsVersion || structSize != MetricsStructSize {
		return 0, "error", ErrShmInvalid
	}
	flags := binary.LittleEndian.Uint32(page[24:28])
	if flags&FeatCL9 == 0 {
		return 0, "unsupported_legacy", nil
	}

	// page is page-aligned from mmap(2); offset 576 is 8-byte aligned.
	epochPtr := (*uint64)(unsafe.Pointer(&page[OffsetCL9PolicyEpoch]))
	newEpoch := atomic.AddUint64(epochPtr, 1)
	return newEpoch, "bumped", nil
}
