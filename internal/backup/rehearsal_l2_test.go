package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"testing"
)

func TestExtractBackupIntoSandboxRejectsTraversalAndExtractsValidTar(t *testing.T) {
	// 1. Valid tar.gz
	var good bytes.Buffer
	gz := gzip.NewWriter(&good)
	tw := tar.NewWriter(gz)
	payload := []byte("<?php echo 'ok';")
	_ = tw.WriteHeader(&tar.Header{Name: "home/index.php", Mode: 0o644, Size: int64(len(payload))})
	_, _ = tw.Write(payload)
	_ = tw.Close()
	_ = gz.Close()

	files, nbytes, err := extractBackupIntoSandbox(context.Background(), "files", &good, t.TempDir(), RehearsalLimits{MaxFiles: 100, MaxPlainBytes: 1 << 20})
	if err != nil {
		t.Fatalf("valid L2 extract failed: %v", err)
	}
	if files != 1 || nbytes != int64(len(payload)) {
		t.Fatalf("unexpected L2 counts: files=%d bytes=%d", files, nbytes)
	}

	// 2. Traversal attack tar.gz MUST be rejected
	var evil bytes.Buffer
	gz2 := gzip.NewWriter(&evil)
	tw2 := tar.NewWriter(gz2)
	_ = tw2.WriteHeader(&tar.Header{Name: "../../etc/cron.d/pwn", Mode: 0o644, Size: 3})
	_, _ = tw2.Write([]byte("bad"))
	_ = tw2.Close()
	_ = gz2.Close()

	if _, _, err := extractBackupIntoSandbox(context.Background(), "files", &evil, t.TempDir(), RehearsalLimits{MaxFiles: 100, MaxPlainBytes: 1 << 20}); err == nil {
		t.Fatal("expected traversal tar entry to be rejected by L2 sandbox")
	}
}
