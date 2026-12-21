// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type jobClock struct{ t time.Time }

func (c *jobClock) now() time.Time { return c.t }

func jobPath(id string) string { return "/api/v1/jobs/" + id }

func TestJobs(t *testing.T) {
	t.Parallel()
	c := &jobClock{t: time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)}
	j := newJobs(c.now, slog.New(slog.DiscardHandler))
	release := make(chan struct{})
	job, err := j.start("verify", "token:a", time.Hour, jobPath, func(ctx context.Context, _ *atomic.Int64) (any, error) {
		<-release
		return 7, nil
	})
	if err != nil || job.State != JobRunning || job.ID == "" || job.StartedBy != "token:a" {
		t.Fatalf("%+v %v", job, err)
	}
	_, err = j.start("verify", "token:b", time.Hour, jobPath, nil)
	var p *Problem
	if !errors.As(err, &p) || p.Code != ProblemJobRunning || p.Existing != jobPath(job.ID) {
		t.Errorf("a second job: %v", err)
	}
	close(release)
	if err := j.close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got, ok := j.get(job.ID); !ok || got.State != JobDone || got.Result != 7 || got.FinishedAt.IsZero() {
		t.Errorf("done: %+v", got)
	}
}

func TestJobFails(t *testing.T) {
	t.Parallel()
	j := newJobs(time.Now, slog.New(slog.DiscardHandler))
	failed, err := j.start("export", "token:a", time.Hour, jobPath, func(context.Context, *atomic.Int64) (any, error) {
		return nil, errors.New("x")
	})
	if err != nil {
		t.Fatal(err)
	}
	j.wg.Wait()
	if err := j.close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got, _ := j.get(failed.ID); got.State != JobFailed || got.Result != nil || got.Reason != JobDatabase {
		t.Errorf("failed: %+v", got)
	}
	if _, ok := j.get("nope"); ok {
		t.Error("an unknown id is found")
	}
	if _, err := j.start("verify", "token:a", time.Hour, jobPath, nil); codeOf(err) != ProblemUnavailable {
		t.Errorf("after close: %v", err)
	}
}

// TestJobPanics: a panic in a job marks it failed and logs the stack, never the panic value, and the node runs on.
func TestJobPanics(t *testing.T) {
	t.Parallel()
	var logged bytes.Buffer
	j := newJobs(time.Now, slog.New(slog.NewTextHandler(&logged, nil)))
	job, err := j.start("verify", "token:a", time.Hour, jobPath, func(context.Context, *atomic.Int64) (any, error) {
		panic("value-from-a-client")
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := j.close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got, _ := j.get(job.ID); got.State != JobFailed || got.Result != nil || got.FinishedAt.IsZero() ||
		got.Reason != JobInternal {
		t.Errorf("after the panic: %+v", got)
	}
	if !strings.Contains(logged.String(), "stack=") || strings.Contains(logged.String(), "value-from-a-client") {
		t.Errorf("log: %s", logged.String())
	}
}

func TestJobsPrune(t *testing.T) {
	t.Parallel()
	c := &jobClock{t: time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)}
	j := newJobs(c.now, slog.New(slog.DiscardHandler))
	done := func(context.Context, *atomic.Int64) (any, error) { return nil, nil }
	first, err := j.start("a", "x", time.Hour, jobPath, done)
	if err != nil {
		t.Fatal(err)
	}
	j.wg.Wait()
	c.t = c.t.Add(jobKeep)
	if _, err := j.start("a", "x", time.Hour, jobPath, done); err != nil {
		t.Fatal(err)
	}
	if _, ok := j.get(first.ID); ok {
		t.Error("a job older than a day was kept")
	}
	j.wg.Wait()
	for range maxJobs + 10 {
		if _, err := j.start("a", "x", time.Hour, jobPath, done); err != nil {
			t.Fatal(err)
		}
		j.wg.Wait()
	}
	if len(j.byID) > maxJobs || len(j.order) != len(j.byID) {
		t.Errorf("%d jobs kept, %d in order", len(j.byID), len(j.order))
	}
}

func TestJobsCloseWaits(t *testing.T) {
	t.Parallel()
	j := newJobs(time.Now, slog.New(slog.DiscardHandler))
	release := make(chan struct{})
	if _, err := j.start("a", "x", time.Hour, jobPath, func(context.Context, *atomic.Int64) (any, error) {
		<-release
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := j.close(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("close with an ended context: %v", err)
	}
	close(release)
	j.wg.Wait()
}

// TestJobProgressAndEnds: a running job shows what it counted so far; a job past its time limit fails with
// time-limit, and one that a stop of the node ends fails with node-stopping.
func TestJobProgressAndEnds(t *testing.T) {
	t.Parallel()
	j := newJobs(time.Now, slog.New(slog.DiscardHandler))
	counted, release := make(chan struct{}), make(chan struct{})
	job, err := j.start("verify", "token:a", time.Hour, jobPath, func(_ context.Context, p *atomic.Int64) (any, error) {
		p.Store(42)
		close(counted)
		<-release
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	<-counted
	if got, _ := j.get(job.ID); got.State != JobRunning || got.Progress() != 42 {
		t.Errorf("while it runs: %+v, %d", got, got.Progress())
	}
	close(release)
	j.wg.Wait()
	if (Job{}).Progress() != 0 {
		t.Error("a job without a counter counted")
	}
	wait := func(ctx context.Context, _ *atomic.Int64) (any, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	slow, err := j.start("verify", "token:a", time.Millisecond, jobPath, wait)
	if err != nil {
		t.Fatal(err)
	}
	j.wg.Wait()
	if got, _ := j.get(slow.ID); got.State != JobFailed || got.Reason != JobTimeLimit {
		t.Errorf("past the time limit: %+v", got)
	}
	stopped, err := j.start("verify", "token:a", time.Hour, jobPath, wait)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got, _ := j.get(stopped.ID); got.State != JobFailed || got.Reason != JobStopped {
		t.Errorf("at the stop: %+v", got)
	}
}
