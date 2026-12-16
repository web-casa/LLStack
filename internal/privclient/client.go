// Package privclient communicates with llstack-priv over Unix socket using
// the versioned JSON-line protocol (ProtocolVersion = 2).
package privclient

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"time"

	"github.com/web-casa/llstack-panel/internal/priv"
)

// maxResponseSize caps single-response reads (accommodates 16 MiB base64 file reads).
const maxResponseSize = 24 << 20

// Client invokes allowlisted operations on llstack-priv.
type Client struct {
	sockPath string
	timeout  time.Duration
}

// New creates a Client targeting sockPath (default /run/llstack/priv.sock).
func New(sockPath string, timeout time.Duration) *Client {
	return &Client{sockPath: sockPath, timeout: timeout}
}

func isTransientDialErr(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ENOENT) ||
		errors.Is(err, os.ErrNotExist) ||
		errors.Is(err, syscall.EAGAIN)
}

func (c *Client) dialWithRetry(ctx context.Context) (net.Conn, error) {
	backoffs := []time.Duration{0, 100 * time.Millisecond, 250 * time.Millisecond}
	d := net.Dialer{Timeout: c.timeout}
	var lastErr error
	for _, wait := range backoffs {
		if wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
		}
		conn, err := d.DialContext(ctx, "unix", c.sockPath)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if !isTransientDialErr(err) {
			break
		}
	}
	return nil, lastErr
}

// Call invokes a single allowlisted op using protocol v2; ok=false returns an error.
func (c *Client) Call(ctx context.Context, op string, args map[string]any) (map[string]any, error) {
	return c.CallWithKey(ctx, op, args, "")
}

// CallWithKey invokes a single op with an optional idempotency key.
func (c *Client) CallWithKey(ctx context.Context, op string, args map[string]any, idempotencyKey string) (map[string]any, error) {
	req := priv.Request{
		Version:        priv.ProtocolVersion,
		Op:             op,
		RequestID:      newRequestID(),
		IdempotencyKey: idempotencyKey,
	}
	if args != nil {
		b, err := json.Marshal(args)
		if err != nil {
			return nil, fmt.Errorf("args kodlama: %w", err)
		}
		req.Args = b
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	payload = append(payload, '\n')

	conn, err := c.dialWithRetry(ctx)
	if err != nil {
		return nil, fmt.Errorf("priv helper'a bağlanılamadı: %w", err)
	}
	defer conn.Close()
	deadline := time.Now().Add(c.timeout)
	if dl, ok := ctx.Deadline(); ok {
		if op == "site.tar_extract" || op == "site.tar_pack" || dl.Before(deadline) {
			deadline = dl
		}
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}

	if _, err := conn.Write(payload); err != nil {
		return nil, fmt.Errorf("istek yazılamadı: %w", err)
	}
	// Half-close the write side immediately so AF_UNIX never sees unread client bytes on server close.
	if uc, ok := conn.(*net.UnixConn); ok {
		_ = uc.CloseWrite()
	}
	br := bufio.NewReader(io.LimitReader(conn, maxResponseSize))
	b, err := br.ReadBytes('\n')
	if err != nil && !(errors.Is(err, io.EOF) && len(bytes.TrimSpace(b)) > 0) {
		return nil, fmt.Errorf("yanıt okunamadı: %w", err)
	}

	var resp priv.Response
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&resp); err != nil {
		return nil, fmt.Errorf("yanıt çözümlenemedi: %w", err)
	}
	if resp.Version != 0 && resp.Version != priv.ProtocolVersion {
		return nil, fmt.Errorf("priv protocol version mismatch: got %d, want %d", resp.Version, priv.ProtocolVersion)
	}
	if resp.RequestID != "" && resp.RequestID != req.RequestID {
		return nil, fmt.Errorf("priv response request_id mismatch: got %q, want %q", resp.RequestID, req.RequestID)
	}
	if !resp.OK {
		return nil, fmt.Errorf("priv op %q: %s", op, resp.Error)
	}
	data, _ := resp.Data.(map[string]any)
	return data, nil
}

func newRequestID() string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("req-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}
