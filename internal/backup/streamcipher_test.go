package backup

import (
	"bytes"
	"crypto/rand"
	"io"
	"testing"
)

func TestCipherRoundtripBuffer(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)

	var buf bytes.Buffer
	ew, err := EncryptWriter(key, &buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ew.Write([]byte("hello world")); err != nil {
		t.Fatal(err)
	}
	ew.Close()

	if !bytes.HasPrefix(buf.Bytes(), magic) {
		t.Fatal("imza yazılmadı")
	}
	if bytes.Contains(buf.Bytes(), []byte("hello world")) {
		t.Fatal("şifreli akışta düz metin var")
	}

	dr, err := DecryptReader(key, &buf)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := io.ReadAll(dr)
	if err != nil {
		t.Fatal(err)
	}
	if string(plain) != "hello world" {
		t.Fatalf("roundtrip bozuk: %q", plain)
	}
}

func TestCipherRejectsTruncationAndReordering(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)

	// Write 2 full chunks (> 64 KiB) + final chunk
	data := bytes.Repeat([]byte("A"), chunkSize)
	data = append(data, bytes.Repeat([]byte("B"), 1024)...)
	var buf bytes.Buffer
	ew, err := EncryptWriter(key, &buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ew.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := ew.Close(); err != nil {
		t.Fatal(err)
	}
	full := buf.Bytes()

	// 1. Truncate off the final authenticated EOF chunk -> MUST fail!
	// Header: 5 + 16 = 21 bytes; parse chunk lengths to slice off final chunk.
	pos := len(magic) + streamIDSize
	var chunkBounds [][2]int
	for pos < len(full) {
		clen := int(full[pos])<<24 | int(full[pos+1])<<16 | int(full[pos+2])<<8 | int(full[pos+3])
		end := pos + 4 + clen
		chunkBounds = append(chunkBounds, [2]int{pos, end})
		pos = end
	}
	if len(chunkBounds) != 3 {
		t.Fatalf("expected 3 chunks (2 data + 1 final), got %d", len(chunkBounds))
	}

	truncated := append([]byte(nil), full[:chunkBounds[2][0]]...)
	dr, err := DecryptReader(key, bytes.NewReader(truncated))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(dr); err == nil {
		t.Fatal("expected error on chunk-boundary truncation without final chunk")
	}

	// 2. Swap chunk 0 and chunk 1 -> MUST fail due to chunkIdx AAD mismatch!
	reordered := append([]byte(nil), full[:len(magic)+streamIDSize]...)
	reordered = append(reordered, full[chunkBounds[1][0]:chunkBounds[1][1]]...)
	reordered = append(reordered, full[chunkBounds[0][0]:chunkBounds[0][1]]...)
	reordered = append(reordered, full[chunkBounds[2][0]:chunkBounds[2][1]]...)
	dr2, err := DecryptReader(key, bytes.NewReader(reordered))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(dr2); err == nil {
		t.Fatal("expected error on reordered chunks")
	}
}
