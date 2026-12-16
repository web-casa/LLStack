//go:build linux

package priv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	scriptOpMaxOutputBytes     = 256 << 10 // 256 KiB cap on captured script stdout/stderr
	scriptOpWorkerRespMaxBytes = 512 << 10 // 512 KiB cap on worker JSON response envelope
)

// limitedBuffer captures at most max bytes and discards the rest so runaway script output
// can never OOM the worker or llstack-priv parent process.
type limitedBuffer struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func newLimitedBuffer(max int) *limitedBuffer {
	return &limitedBuffer{max: max}
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	if l.buf.Len() < l.max {
		rem := l.max - l.buf.Len()
		if len(p) > rem {
			l.buf.Write(p[:rem])
			l.truncated = true
		} else {
			l.buf.Write(p)
		}
	} else if len(p) > 0 {
		l.truncated = true
	}
	return origLen, nil
}

func (l *limitedBuffer) Bytes() []byte {
	b := l.buf.Bytes()
	if l.truncated {
		out := make([]byte, 0, len(b)+24)
		out = append(out, b...)
		out = append(out, []byte("\n...[output truncated]")...)
		return out
	}
	return b
}

func (l *limitedBuffer) String() string {
	return string(l.Bytes())
}

// runScriptOp executes script.op by re-execing this binary in LLSTACK_SCRIPT_WORKER=1 mode
// dropped strictly to the target site's www-<site> UID/GID with bounded output capture.
func runScriptOp(ctx context.Context, raw json.RawMessage) (map[string]any, error) {
	args, content, err := validateScriptOp(raw)
	if err != nil {
		return nil, err
	}

	pu, err := user.Lookup("www-" + args.Site)
	if err != nil {
		return nil, fmt.Errorf("script.op: site user not found: %w", err)
	}
	uid, err1 := strconv.Atoi(pu.Uid)
	gid, err2 := strconv.Atoi(pu.Gid)
	if err1 != nil || err2 != nil {
		return nil, errors2(err1, err2)
	}

	self, err := os.Executable()
	if err != nil {
		return nil, err
	}

	argv := []string{args.Site, args.Cwd}
	cmd := exec.CommandContext(ctx, self, argv...)
	cmd.Env = []string{
		"PATH=/usr/local/bin:/usr/bin:/bin",
		"LANG=C.UTF-8",
		"HOME=/srv/llstack/sites/" + args.Site + "/home",
		"TMPDIR=/srv/llstack/sites/" + args.Site + "/tmp",
		"LLSTACK_SCRIPT_WORKER=1",
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{}},
		Pdeathsig:  syscall.SIGTERM,
	}
	cmd.Stdin = bytes.NewReader(content)

	out := newLimitedBuffer(scriptOpWorkerRespMaxBytes)
	cmd.Stdout = out
	cmd.Stderr = out
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("script.op worker: %v: %s", err, truncateOutput(out.Bytes()))
	}

	var resp struct {
		OK    bool            `json:"ok"`
		Data  json.RawMessage `json:"data"`
		Error string          `json:"error"`
	}
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		return nil, fmt.Errorf("script.op response decode: %w", err)
	}
	if !resp.OK {
		return nil, fmt.Errorf("script.op: %s", resp.Error)
	}
	var data map[string]any
	if len(resp.Data) > 0 {
		if err := json.Unmarshal(resp.Data, &data); err != nil {
			return nil, err
		}
	}
	return data, nil
}

func ScriptWorkerMain(argv []string) int {
	worker := &fileWorker{}
	if len(argv) < 2 {
		worker.fail("missing arguments")
		return 1
	}
	siteID := argv[0]
	cwd := argv[1]
	if !reSiteID.MatchString(siteID) {
		worker.fail("invalid site id")
		return 1
	}

	// Enforce private umask and no-new-privileges before running untrusted deploy scripts.
	syscall.Umask(0o027)
	_ = unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)

	worker.joinCgroup(siteID)

	absCwd, err := worker.resolveRel(siteID, cwd)
	if err != nil {
		worker.fail("invalid cwd: " + err.Error())
		return 1
	}

	scriptBytes, err := ioReadAllLimit(os.Stdin, 4<<20)
	if err != nil {
		worker.fail("read script failed: " + err.Error())
		return 1
	}

	cmd := exec.Command("/usr/bin/bash")
	cmd.Dir = absCwd
	cmd.Env = []string{
		"PATH=/usr/local/bin:/usr/bin:/bin",
		"LANG=C.UTF-8",
		"HOME=/srv/llstack/sites/" + siteID + "/home",
		"TMPDIR=/srv/llstack/sites/" + siteID + "/tmp",
	}
	cmd.Stdin = bytes.NewReader(scriptBytes)

	out := newLimitedBuffer(scriptOpMaxOutputBytes)
	cmd.Stdout = out
	cmd.Stderr = out

	err = cmd.Run()
	if err != nil {
		worker.fail(fmt.Sprintf("script failed: %v\nOutput:\n%s", err, truncateOutput(out.Bytes())))
		return 1
	}

	worker.ok(map[string]any{"output": truncateOutput(out.Bytes())})
	return 0
}
