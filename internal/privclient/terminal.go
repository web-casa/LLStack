package privclient

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/web-casa/llstack-panel/internal/priv"
)

// TerminalStream wraps a streaming PTY connection to llstack-priv.
type TerminalStream struct {
	conn    net.Conn
	br      *bufio.Reader
	writeMu sync.Mutex
	meta    map[string]any
}

// Meta returns verified process metadata returned by llstack-priv (pid, unit_name, cgroup_path, cap_eff, no_new_privs).
func (t *TerminalStream) Meta() map[string]any {
	return t.meta
}

// ReadFrame reads the next length-prefixed frame from llstack-priv.
func (t *TerminalStream) ReadFrame() (byte, []byte, error) {
	return priv.ReadTermFrame(t.br)
}

// WriteStdin forwards raw terminal input bytes to the sandboxed PTY.
func (t *TerminalStream) WriteStdin(p []byte) error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	return priv.WriteTermFrame(t.conn, priv.TermFrameStdin, p)
}

// Resize sends a terminal window dimension update.
func (t *TerminalStream) Resize(cols, rows uint16) error {
	payload, err := json.Marshal(priv.TermResizePayload{Cols: cols, Rows: rows})
	if err != nil {
		return err
	}
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	return priv.WriteTermFrame(t.conn, priv.TermFrameResize, payload)
}

// Close closes the underlying Unix socket connection, triggering remote unit teardown.
func (t *TerminalStream) Close() error {
	return t.conn.Close()
}

// AttachTerminal opens a streaming sandboxed PTY session via llstack-priv's terminal.attach op.
func (c *Client) AttachTerminal(ctx context.Context, args priv.TermAttachArgs) (*TerminalStream, error) {
	rawArgs, err := json.Marshal(args)
	if err != nil {
		return nil, fmt.Errorf("encode terminal args: %w", err)
	}
	req := priv.Request{
		Version:   priv.ProtocolVersion,
		Op:        "terminal.attach",
		Args:      rawArgs,
		RequestID: newRequestID(),
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	payload = append(payload, '\n')

	conn, err := c.dialWithRetry(ctx)
	if err != nil {
		return nil, fmt.Errorf("connect priv helper for terminal: %w", err)
	}
	// Bound initial handshake; clear deadline once streaming begins.
	if err := conn.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if _, err := conn.Write(payload); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("write terminal.attach request: %w", err)
	}

	br := bufio.NewReaderSize(conn, 32*1024)
	line, err := br.ReadBytes('\n')
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read terminal.attach handshake: %w", err)
	}
	var resp priv.Response
	if err := json.Unmarshal(line, &resp); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("decode terminal.attach handshake: %w", err)
	}
	if !resp.OK {
		_ = conn.Close()
		if resp.Error == "" {
			return nil, errors.New("terminal.attach rejected")
		}
		return nil, errors.New(resp.Error)
	}
	_ = conn.SetDeadline(time.Time{})

	meta, _ := resp.Data.(map[string]any)
	return &TerminalStream{
		conn: conn,
		br:   br,
		meta: meta,
	}, nil
}
