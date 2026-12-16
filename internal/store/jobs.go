package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// Job represents a durable background or administrative task stored in SQLite.
type Job struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	Target     string `json:"target"`
	Status     string `json:"status"` // queued | running | succeeded | failed | interrupted
	Payload    string `json:"payload"`
	Result     string `json:"result"`
	Error      string `json:"error"`
	Attempts   int    `json:"attempts"`
	CreatedAt  string `json:"created_at"`
	StartedAt  string `json:"started_at"`
	FinishedAt string `json:"finished_at"`
}

const jobTimeLayout = "2006-01-02T15:04:05.000000000Z"

// CreateJob inserts a new durable job record.
func (s *Store) CreateJob(ctx context.Context, j Job) error {
	if j.Status == "" {
		j.Status = "queued"
	}
	if j.Payload == "" {
		j.Payload = "{}"
	}
	now := time.Now().UTC().Format(jobTimeLayout)
	if j.CreatedAt == "" {
		j.CreatedAt = now
	}
	if j.Status == "running" {
		if j.Attempts == 0 {
			j.Attempts = 1
		}
		if j.StartedAt == "" {
			j.StartedAt = now
		}
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO jobs
		(id, kind, target, status, payload, result, error, attempts, created_at, started_at, finished_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		j.ID, j.Kind, j.Target, j.Status, j.Payload, j.Result, j.Error, j.Attempts, j.CreatedAt, j.StartedAt, j.FinishedAt)
	if err != nil {
		return fmt.Errorf("create job: %w", err)
	}
	return nil
}

// MarkJobRunning transitions a job to running and increments attempts.
func (s *Store) MarkJobRunning(ctx context.Context, id string) error {
	now := time.Now().UTC().Format(jobTimeLayout)
	_, err := s.db.ExecContext(ctx,
		`UPDATE jobs SET status = 'running', attempts = attempts + 1, started_at = ?, error = '' WHERE id = ?`,
		now, id)
	return err
}

// MarkJobFinished transitions a job to succeeded or failed with output/error.
func (s *Store) MarkJobFinished(ctx context.Context, id, status, result, errMsg string) error {
	now := time.Now().UTC().Format(jobTimeLayout)
	_, err := s.db.ExecContext(ctx,
		`UPDATE jobs SET status = ?, result = ?, error = ?, finished_at = ? WHERE id = ?`,
		status, result, errMsg, now, id)
	return err
}

// RecoverInterruptedJobs marks any jobs left in 'queued' or 'running' state from an abrupt
// restart or crash as 'interrupted' so operators can inspect and re-run them.
func (s *Store) RecoverInterruptedJobs(ctx context.Context) (int64, error) {
	now := time.Now().UTC().Format(jobTimeLayout)
	res, err := s.db.ExecContext(ctx,
		`UPDATE jobs SET status = 'interrupted', error = 'interrupted by daemon restart', finished_at = ? WHERE status IN ('queued', 'running')`,
		now)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// GetJob retrieves a single job by ID.
func (s *Store) GetJob(ctx context.Context, id string) (*Job, error) {
	var j Job
	err := s.db.QueryRowContext(ctx, `SELECT id, kind, target, status, payload, result, error, attempts, created_at, started_at, finished_at
		FROM jobs WHERE id = ?`, id).Scan(
		&j.ID, &j.Kind, &j.Target, &j.Status, &j.Payload, &j.Result, &j.Error, &j.Attempts, &j.CreatedAt, &j.StartedAt, &j.FinishedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &j, nil
}

// ListJobs returns the most recent jobs (descending created_at).
func (s *Store) ListJobs(ctx context.Context, limit int) ([]Job, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, kind, target, status, payload, result, error, attempts, created_at, started_at, finished_at
		FROM jobs ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []Job{}
	for rows.Next() {
		var j Job
		if err := rows.Scan(&j.ID, &j.Kind, &j.Target, &j.Status, &j.Payload, &j.Result, &j.Error, &j.Attempts, &j.CreatedAt, &j.StartedAt, &j.FinishedAt); err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}
