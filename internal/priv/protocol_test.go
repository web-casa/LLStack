package priv

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDecodeValid(t *testing.T) {
	req, err := decodeRequest(bytes.NewBufferString(`{"op":"priv.ping","args":{"x":1},"request_id":"r1"}`))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if req.Op != "priv.ping" || req.RequestID != "r1" {
		t.Fatalf("alanlar hatalı: %+v", req)
	}
}

// args verilmediğinde {} kabul edilmeli.
func TestDecodeMissingArgs(t *testing.T) {
	req, err := decodeRequest(bytes.NewBufferString(`{"op":"priv.ping"}`))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if string(req.Args) != `{}` {
		t.Fatalf("args varsayılanı bekleniyordu: %s", req.Args)
	}
}

func TestDecodeRejectsUnknownFields(t *testing.T) {
	if _, err := decodeRequest(bytes.NewBufferString(`{"op":"priv.ping","shell_cmd":"rm -rf /"}`)); err == nil {
		t.Fatal("bilinmeyen alan kabul edildi")
	}
}

func TestDecodeRejectsTrailingData(t *testing.T) {
	if _, err := decodeRequest(bytes.NewBufferString(`{"op":"priv.ping"}{"op":"x"}`)); err == nil {
		t.Fatal("artık veri kabul edildi")
	}
}

func TestDecodeRejectsEmptyOp(t *testing.T) {
	if _, err := decodeRequest(bytes.NewBufferString(`{"op":""}`)); err == nil {
		t.Fatal("boş op kabul edildi")
	}
}

func TestDecodeRejectsOversize(t *testing.T) {
	big := `{"op":"priv.ping","args":{"pad":"` + strings.Repeat("a", maxRequestSize) + `"}}`
	if _, err := decodeRequest(bytes.NewBufferString(big)); err == nil {
		t.Fatal("64 KiB üstü istek kabul edildi")
	}
}

func TestDecodeRejectsGarbage(t *testing.T) {
	for _, in := range []string{``, `{`, `"x"`, `{"op":1}`, `{"args":"string değil"}`} {
		if _, err := decodeRequest(bytes.NewBufferString(in)); err == nil {
			t.Fatalf("bozuk girdi kabul edildi: %q", in)
		}
	}
}

// Sunucu smoke testinden gelen regresyon: istemci isteği gönderir ve
// yazma tarafını KAPATMADAN yanıt bekler. decodeRequest tek JSON değerini
// okuyup dönmeli; EOF beklemek zaman aşımı üretirdi.
func TestDecodeStreamingWithoutHalfClose(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		client.Write([]byte(`{"op":"priv.ping","request_id":"r1"}`))
		client.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 512)
		if _, err := client.Read(buf); err != nil {
			t.Errorf("yanıt alınamadı: %v", err)
		}
	}()

	req, err := decodeRequest(server)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if req.Op != "priv.ping" || req.RequestID != "r1" {
		t.Fatalf("istek hatalı: %+v", req)
	}
	// İstemci yazma tarafını kapatmasa bile yanıt hemen yazılabilmeli.
	server.Write([]byte("{\"ok\":true}\n"))
	<-done
}

func TestResponseRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := writeResponse(&buf, Response{OK: true, Data: map[string]any{"exists": true}, RequestID: "r9"}); err != nil {
		t.Fatal(err)
	}
	got := buf.String()
	if !strings.HasSuffix(got, "\n") {
		t.Fatal("yanıt satır sonu ile bitmeli")
	}
	var resp Response
	if err := json.Unmarshal(buf.Bytes(), &resp); err != nil {
		t.Fatalf("yanıt çözümlenemedi: %v", err)
	}
	if !resp.OK || resp.RequestID != "r9" {
		t.Fatalf("yanıt alanları hatalı: %+v", resp)
	}
}

// Regression: terminal.attach sends a JSON handshake then switches the same UnixConn
// to bidirectional TermFrame streaming. writeResponseKeepOpen MUST NOT half-close
// the socket write side (unlike one-shot writeResponse).
func TestWriteResponseKeepOpenAllowsStreamingOnUnixSocket(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "term.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	srvErr := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			srvErr <- err
			return
		}
		defer conn.Close()
		if err := writeResponseKeepOpen(conn, Response{OK: true, Data: map[string]any{"session_id": "abc123"}, RequestID: "t1"}); err != nil {
			srvErr <- err
			return
		}
		if err := WriteTermFrame(conn, TermFrameStdout, []byte("hello-pty\n")); err != nil {
			srvErr <- err
			return
		}
		srvErr <- nil
	}()

	cli, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatalf("dial unix: %v", err)
	}
	defer cli.Close()
	_ = cli.SetDeadline(time.Now().Add(3 * time.Second))

	br := bufio.NewReader(cli)
	line, err := br.ReadBytes('\n')
	if err != nil {
		t.Fatalf("read handshake: %v", err)
	}
	var resp Response
	if err := json.Unmarshal(line, &resp); err != nil || !resp.OK {
		t.Fatalf("invalid handshake: err=%v resp=%+v", err, resp)
	}
	ft, payload, err := ReadTermFrame(br)
	if err != nil {
		t.Fatalf("read streamed TermFrame after handshake: %v", err)
	}
	if ft != TermFrameStdout || string(payload) != "hello-pty\n" {
		t.Fatalf("unexpected frame: type=%d payload=%q", ft, string(payload))
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("server streaming error: %v", err)
	}
}
