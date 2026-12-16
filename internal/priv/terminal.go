package priv

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
)

const (
	TermFrameStdin  byte = 0x01
	TermFrameStdout byte = 0x02
	TermFrameResize byte = 0x03
	TermFrameExit   byte = 0x04

	maxTermFrameBytes = 64 << 10 // 64 KiB per frame
	maxTerminalConns  = 8
)

var reTermSessionID = regexp.MustCompile(`^[a-f0-9]{16,40}$`)

// TermAttachArgs configures a sandboxed systemd-run PTY session for a site.
type TermAttachArgs struct {
	Site           string `json:"site"`
	SessionID      string `json:"session_id"`
	Cols           uint16 `json:"cols"`
	Rows           uint16 `json:"rows"`
	PrivateNetwork *bool  `json:"private_network,omitempty"`
}

// TermResizePayload carries terminal window resize dimensions.
type TermResizePayload struct {
	Cols uint16 `json:"cols"`
	Rows uint16 `json:"rows"`
}

// TermExitPayload reports terminal process exit status.
type TermExitPayload struct {
	ExitCode int    `json:"exit_code"`
	Reason   string `json:"reason,omitempty"`
}

func validateTerminalAttach(cfg *runtimeCfg, raw json.RawMessage) (TermAttachArgs, error) {
	var a TermAttachArgs
	if err := strictDecode(raw, &a); err != nil {
		return a, fmt.Errorf("terminal.attach: %w", err)
	}
	if !reSiteID.MatchString(a.Site) {
		return a, errors.New("terminal.attach: invalid site id")
	}
	if err := cfg.registry.VerifySiteBinding(a.Site, "www-"+a.Site, ""); err != nil {
		return a, fmt.Errorf("terminal.attach: %w", err)
	}
	if !reTermSessionID.MatchString(a.SessionID) {
		return a, errors.New("terminal.attach: invalid session_id (16..40 lowercase hex chars)")
	}
	if a.Cols == 0 {
		a.Cols = 120
	}
	if a.Rows == 0 {
		a.Rows = 32
	}
	if a.Cols < 20 || a.Cols > 400 {
		return a, errors.New("terminal.attach: cols must be between 20 and 400")
	}
	if a.Rows < 5 || a.Rows > 120 {
		return a, errors.New("terminal.attach: rows must be between 5 and 120")
	}
	if a.PrivateNetwork == nil {
		v := true
		a.PrivateNetwork = &v
	}
	return a, nil
}

// WriteTermFrame writes a length-prefixed binary terminal frame [type:1B][len:4B BE][payload].
func WriteTermFrame(w io.Writer, frameType byte, payload []byte) error {
	if len(payload) > maxTermFrameBytes {
		return fmt.Errorf("terminal frame exceeds %d bytes", maxTermFrameBytes)
	}
	var hdr [5]byte
	hdr[0] = frameType
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

// ReadTermFrame reads a length-prefixed binary terminal frame [type:1B][len:4B BE][payload].
func ReadTermFrame(r io.Reader) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[1:5])
	if n > maxTermFrameBytes {
		return 0, nil, fmt.Errorf("terminal frame length %d exceeds limit %d", n, maxTermFrameBytes)
	}
	var payload []byte
	if n > 0 {
		payload = make([]byte, n)
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, err
		}
	}
	return hdr[0], payload, nil
}
