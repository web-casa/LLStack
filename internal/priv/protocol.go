package priv

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// ProtocolVersion is the canonical llstack-priv wire protocol version.
const ProtocolVersion = 2

// maxRequestSize caps single-request payloads (accommodates 16 MiB base64 file writes).
const maxRequestSize = 24 << 20

// Request is a single-line JSON request sent to llstack-priv over Unix socket.
type Request struct {
	Version        int             `json:"version,omitempty"`
	Op             string          `json:"op"`
	Args           json.RawMessage `json:"args"`
	RequestID      string          `json:"request_id"`
	IdempotencyKey string          `json:"idempotency_key,omitempty"`
}

// Response is the single-line JSON response returned by llstack-priv.
type Response struct {
	Version   int    `json:"version,omitempty"`
	OK        bool   `json:"ok"`
	Data      any    `json:"data,omitempty"`
	Error     string `json:"error,omitempty"`
	RequestID string `json:"request_id,omitempty"`
}

// decodeRequest strictly decodes one JSON request from a live stream without
// blocking on EOF (clients keep the write side open while awaiting response).
func decodeRequest(r io.Reader) (*Request, error) {
	dec := json.NewDecoder(io.LimitReader(r, maxRequestSize+1))
	dec.DisallowUnknownFields()

	var req Request
	if err := dec.Decode(&req); err != nil {
		if err == io.EOF {
			return nil, errors.New("boş istek")
		}
		return nil, fmt.Errorf("json çözümleme: %w", err)
	}
	if br := dec.Buffered(); br != nil {
		leftover, err := io.ReadAll(br)
		if err == nil && len(bytes.TrimSpace(leftover)) > 0 {
			return nil, errors.New("istekte artık veri var")
		}
	}
	if req.Version != 0 && req.Version != ProtocolVersion {
		return nil, fmt.Errorf("unsupported protocol version %d (expected %d)", req.Version, ProtocolVersion)
	}
	if len(req.IdempotencyKey) > 128 {
		return nil, errors.New("idempotency_key exceeds 128 bytes")
	}
	if req.Op == "" {
		return nil, errors.New("op boş olamaz")
	}
	if req.Args == nil {
		req.Args = json.RawMessage(`{}`)
	}
	return &req, nil
}

// writeResponse writes a single-line JSON response tagged with ProtocolVersion
// and half-closes the write side on UnixConn so one-shot RPC clients never hit ECONNRESET.
func writeResponse(w io.Writer, resp Response) error {
	err := writeResponseKeepOpen(w, resp)
	if uc, ok := w.(interface{ CloseWrite() error }); ok {
		_ = uc.CloseWrite()
	}
	return err
}

// writeResponseKeepOpen writes a single-line JSON response tagged with ProtocolVersion
// WITHOUT half-closing the connection (required for streaming ops like terminal.attach).
func writeResponseKeepOpen(w io.Writer, resp Response) error {
	if resp.Version == 0 {
		resp.Version = ProtocolVersion
	}
	b, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}
