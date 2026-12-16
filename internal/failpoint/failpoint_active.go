//go:build failpoint

// Package failpoint provides deterministic fault injection points enabled ONLY
// when compiled explicitly with `-tags failpoint` (never in production RPMs).
package failpoint

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// Enabled reports whether the binary was compiled with `-tags failpoint`.
const Enabled = true

type action struct {
	err   error
	delay time.Duration
	once  bool
}

var (
	mu     sync.Mutex
	points = map[string]action{}
)

func init() {
	LoadFromEnv(os.Getenv("LLSTACK_FAILPOINTS"))
}

// LoadFromEnv parses a comma-separated spec such as:
//   site.create.vhost_apply=error,backup.create.before_upload=once:error,php.switch.lsphp_apply=delay:150ms
func LoadFromEnv(spec string) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	for _, item := range strings.Split(spec, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		name, rawAct, ok := strings.Cut(item, "=")
		name = strings.TrimSpace(name)
		rawAct = strings.TrimSpace(rawAct)
		if !ok || name == "" {
			continue
		}
		act := action{}
		if strings.HasPrefix(rawAct, "once:") {
			act.once = true
			rawAct = strings.TrimPrefix(rawAct, "once:")
		}
		switch {
		case rawAct == "error":
			act.err = fmt.Errorf("failpoint %q injected error", name)
		case strings.HasPrefix(rawAct, "error:"):
			act.err = errors.New(strings.TrimPrefix(rawAct, "error:"))
		case strings.HasPrefix(rawAct, "delay:"):
			if d, err := time.ParseDuration(strings.TrimPrefix(rawAct, "delay:")); err == nil && d > 0 {
				act.delay = d
			}
		}
		points[name] = act
	}
}

// EnableError arms a named failpoint to return err (or a default error when err == nil).
func EnableError(name string, err error) {
	if err == nil {
		err = fmt.Errorf("failpoint %q injected error", name)
	}
	mu.Lock()
	points[name] = action{err: err}
	mu.Unlock()
}

// EnableOnceError arms a named failpoint to fire exactly once, then disarm itself.
func EnableOnceError(name string, err error) {
	if err == nil {
		err = fmt.Errorf("failpoint %q injected error", name)
	}
	mu.Lock()
	points[name] = action{err: err, once: true}
	mu.Unlock()
}

// Disable removes a single named failpoint.
func Disable(name string) {
	mu.Lock()
	delete(points, name)
	mu.Unlock()
}

// Reset clears all armed failpoints.
func Reset() {
	mu.Lock()
	clear(points)
	mu.Unlock()
}

// Hit evaluates a named failpoint and returns any injected error.
func Hit(name string) error {
	mu.Lock()
	act, ok := points[name]
	if ok && act.once {
		delete(points, name)
	}
	mu.Unlock()
	if !ok {
		return nil
	}
	if act.delay > 0 {
		time.Sleep(act.delay)
	}
	return act.err
}
