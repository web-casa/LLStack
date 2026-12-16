// Package jobs provides a SQLite-backed durable job ledger with crash recovery.
package jobs

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/web-casa/llstack-panel/internal/store"
)

// ErrInProgress is returned when a job with the same kind+target is already executing.
var ErrInProgress = errors.New("job already in progress")

// Queue tracks durable operations in SQLite and recovers interrupted work on restart.
type Queue struct {
	st      *store.Store
	mu      sync.Mutex
	inFlight map[string]bool // deduplicates active kind+target jobs
}

// New creates a durable Queue backed by SQLite store.
func New(st *store.Store) *Queue {
	return &Queue{st: st, inFlight: map[string]bool{}}
}

// Recover transitions any jobs left in 'running' state after a crash/restart to 'interrupted'.
func (q *Queue) Recover(ctx context.Context) (int64, error) {
	return q.st.RecoverInterruptedJobs(ctx)
}

// RunSync records a job durably, executes fn synchronously, and persists result/error.
func (q *Queue) RunSync(ctx context.Context, kind, target string, payload any, fn func(context.Context) (any, error)) (*store.Job, error) {
	key := kind + ":" + target
	q.mu.Lock()
	if q.inFlight[key] {
		q.mu.Unlock()
		return nil, fmt.Errorf("%w: %s", ErrInProgress, key)
	}
	q.inFlight[key] = true
	q.mu.Unlock()
	defer func() {
		q.mu.Lock()
		delete(q.inFlight, key)
		q.mu.Unlock()
	}()

	payloadJSON := "{}"
	if payload != nil {
		if b, err := json.Marshal(payload); err == nil {
			payloadJSON = string(b)
		}
	}
	id, err := newJobID()
	if err != nil {
		return nil, err
	}
	// Derive a non-canceling execution context with an explicit safety timeout so client disconnect
	// cannot leave an active job wedged in 'running' state.
	execCtx, execCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Minute)
	defer execCancel()

	// Atomically record job directly in 'running' state (attempts=1) to eliminate
	// any crash window between queued creation and running transition.
	if err := q.st.CreateJob(execCtx, store.Job{
		ID:       id,
		Kind:     kind,
		Target:   target,
		Status:   "running",
		Attempts: 1,
		Payload:  payloadJSON,
	}); err != nil {
		return nil, err
	}

	res, runErr := fn(execCtx)
	finCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if runErr != nil {
		if mErr := q.st.MarkJobFinished(finCtx, id, "failed", "", runErr.Error()); mErr != nil {
			runErr = errors.Join(runErr, fmt.Errorf("mark job failed: %w", mErr))
		}
		j, _ := q.st.GetJob(finCtx, id)
		return j, runErr
	}
	resJSON := "{}"
	if res != nil {
		if b, err := json.Marshal(res); err == nil {
			resJSON = string(b)
		}
	}
	if mErr := q.st.MarkJobFinished(finCtx, id, "succeeded", resJSON, ""); mErr != nil {
		j, _ := q.st.GetJob(finCtx, id)
		return j, fmt.Errorf("mark job succeeded: %w", mErr)
	}
	j, _ := q.st.GetJob(finCtx, id)
	return j, nil
}

// List returns recent durable jobs.
func (q *Queue) List(ctx context.Context, limit int) ([]store.Job, error) {
	return q.st.ListJobs(ctx, limit)
}

// Get returns a single job by ID.
func (q *Queue) Get(ctx context.Context, id string) (*store.Job, error) {
	return q.st.GetJob(ctx, id)
}

func newJobID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("crypto/rand job id failed: %w", err)
	}
	return "job_" + hex.EncodeToString(b[:]), nil
}
