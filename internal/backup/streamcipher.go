// Package backup, site yedeklerini yönetir (ROADMAP W10):
// şifrele-önce-yükle (encrypt-then-upload), retention, restore.
package backup

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
)

// magic is the current authenticated streaming format signature (APBK2):
//   [5B "APBK2"][16B random streamID] + chunks:
//   [4B len][24B nonce][AEAD_Seal(key, nonce, chunk, AAD = streamID || uint64(idx) || finalFlag)]
//   followed by an authenticated empty final chunk (finalFlag = 1) written on Close().
// Legacy APBK1 streams (without streamID/AAD) remain readable for backwards compatibility.
var (
	magic   = []byte("APBK2")
	magicV1 = []byte("APBK1")
)

const (
	chunkSize    = 64 << 10
	streamIDSize = 16
	aadSize      = streamIDSize + 8 + 1
)

func buildChunkAAD(streamID []byte, idx uint64, final bool) [aadSize]byte {
	var aad [aadSize]byte
	copy(aad[:streamIDSize], streamID)
	binary.BigEndian.PutUint64(aad[streamIDSize:streamIDSize+8], idx)
	if final {
		aad[aadSize-1] = 1
	}
	return aad
}

// EncryptWriter writes chunked XChaCha20-Poly1305 ciphertext with per-stream
// random ID, monotonic chunk index AAD, and an authenticated final chunk on Close().
// Callers MUST call Close() to finalize the stream.
func EncryptWriter(key []byte, w io.Writer) (io.WriteCloser, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	var streamID [streamIDSize]byte
	if _, err := rand.Read(streamID[:]); err != nil {
		return nil, fmt.Errorf("generate stream id: %w", err)
	}
	if _, err := w.Write(magic); err != nil {
		return nil, err
	}
	if _, err := w.Write(streamID[:]); err != nil {
		return nil, err
	}
	return &encryptWriter{aead: aead, w: w, streamID: streamID}, nil
}

type encryptWriter struct {
	aead interface {
		Seal(dst, nonce, plaintext, additionalData []byte) []byte
		NonceSize() int
	}
	w        io.Writer
	streamID [streamIDSize]byte
	chunkIdx uint64
	closed   bool
}

func (e *encryptWriter) sealChunk(plain []byte, final bool) error {
	nonce := make([]byte, e.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	aad := buildChunkAAD(e.streamID[:], e.chunkIdx, final)
	ct := e.aead.Seal(nil, nonce, plain, aad[:])
	blob := append(nonce, ct...)
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(blob)))
	if _, err := e.w.Write(lenBuf[:]); err != nil {
		return err
	}
	if _, err := e.w.Write(blob); err != nil {
		return err
	}
	e.chunkIdx++
	return nil
}

func (e *encryptWriter) Write(p []byte) (int, error) {
	if e.closed {
		return 0, errors.New("write to closed encryptWriter")
	}
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > chunkSize {
			n = chunkSize
		}
		if err := e.sealChunk(p[:n], false); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (e *encryptWriter) Close() error {
	if e.closed {
		return nil
	}
	e.closed = true
	return e.sealChunk(nil, true)
}

// DecryptReader returns a streaming AEAD reader supporting APBK2 (authenticated
// chunk ordering + final-chunk truncation detection) and legacy APBK1 streams.
func DecryptReader(key []byte, r io.Reader) (io.Reader, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	head := make([]byte, len(magic))
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, errors.New("backup header could not be read")
	}
	switch {
	case bytes.Equal(head, magic):
		var streamID [streamIDSize]byte
		if _, err := io.ReadFull(r, streamID[:]); err != nil {
			return nil, errors.New("backup stream id could not be read")
		}
		return &decryptReader{aead: aead, r: r, v2: true, streamID: streamID}, nil
	case bytes.Equal(head, magicV1):
		return &decryptReader{aead: aead, r: r, v2: false}, nil
	default:
		return nil, errors.New("invalid backup file (magic header mismatch)")
	}
}

type decryptReader struct {
	aead interface {
		Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
		NonceSize() int
		Overhead() int
	}
	r        io.Reader
	v2       bool
	streamID [streamIDSize]byte
	chunkIdx uint64
	sawFinal bool
	pending  []byte
	err      error
}

func (d *decryptReader) Read(p []byte) (int, error) {
	if d.err != nil {
		return 0, d.err
	}
	for len(d.pending) == 0 {
		if d.sawFinal {
			// Ensure no unauthenticated trailing bytes were appended after the final chunk.
			var extra [1]byte
			n, err := d.r.Read(extra[:])
			if n > 0 {
				d.err = errors.New("unexpected trailing data after backup end-of-stream")
				return 0, d.err
			}
			if err != nil && !errors.Is(err, io.EOF) {
				d.err = err
				return 0, d.err
			}
			d.err = io.EOF
			return 0, io.EOF
		}

		var lenBuf [4]byte
		if _, err := io.ReadFull(d.r, lenBuf[:]); err != nil {
			if errors.Is(err, io.EOF) && d.v2 {
				// Truncation at a chunk boundary before authenticated final chunk!
				d.err = errors.New("truncated backup archive (missing final authentication tag)")
				return 0, d.err
			}
			d.err = err
			return 0, err
		}
		ctLen := int(binary.BigEndian.Uint32(lenBuf[:]))
		minLen := d.aead.NonceSize() + d.aead.Overhead()
		if ctLen < minLen || ctLen > chunkSize+minLen {
			d.err = errors.New("corrupted backup chunk size")
			return 0, d.err
		}
		ct := make([]byte, ctLen)
		if _, err := io.ReadFull(d.r, ct); err != nil {
			d.err = fmt.Errorf("backup read: %w", err)
			return 0, d.err
		}
		nonce, body := ct[:d.aead.NonceSize()], ct[d.aead.NonceSize():]
		if !d.v2 {
			plain, err := d.aead.Open(nil, nonce, body, nil)
			if err != nil {
				d.err = errors.New("backup authentication failed (corrupted or tampered data)")
				return 0, d.err
			}
			d.pending = plain
			continue
		}

		// APBK2: check non-final chunk first; if empty payload, check final chunk.
		if len(body) == d.aead.Overhead() {
			finalAAD := buildChunkAAD(d.streamID[:], d.chunkIdx, true)
			if _, err := d.aead.Open(nil, nonce, body, finalAAD[:]); err == nil {
				d.chunkIdx++
				d.sawFinal = true
				continue
			}
		}
		aad := buildChunkAAD(d.streamID[:], d.chunkIdx, false)
		plain, err := d.aead.Open(nil, nonce, body, aad[:])
		if err != nil {
			d.err = errors.New("backup authentication failed (corrupted or reordered chunk)")
			return 0, d.err
		}
		d.chunkIdx++
		d.pending = plain
	}
	n := copy(p, d.pending)
	d.pending = d.pending[n:]
	return n, nil
}
