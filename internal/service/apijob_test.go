// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"
)

type jobClock struct{ t time.Time }

func (c *jobClock) now() time.Time { return c.t }

func jobPath(id string) string { return "/api/v1/jobs/" + id }

func TestJobs(t *testing.T) {
	c := &jobClock{t: time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)}
	j := newJobs(c.now, slog.New(slog.DiscardHandler))
	release := make(chan struct{})
	job, err := j.start("verify", "token:a", jobPath, func(ctx context.Context) (any, error) {
		<-release
		return 7, nil
	})
	if err != nil || job.State != JobRunning || job.ID == "" || job.StartedBy != "token:a" {
		t.Fatalf("%+v %v", job, err)
	}
	_, err = j.start("verify", "token:b", jobPath, nil)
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
	j := newJobs(time.Now, slog.New(slog.DiscardHandler))
	failed, err := j.start("export", "token:a", jobPath, func(context.Context) (any, error) {
		return nil, errors.New("x")
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := j.close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got, _ := j.get(failed.ID); got.State != JobFailed || got.Result != nil {
		t.Errorf("failed: %+v", got)
	}
	if _, ok := j.get("nope"); ok {
		t.Error("an unknown id is found")
	}
	if _, err := j.start("verify", "token:a", jobPath, nil); codeOf(err) != ProblemUnavailable {
		t.Errorf("after close: %v", err)
	}
}

// TestJobPanics: a panic in a job marks it failed and logs the stack, never the panic value, and the node runs on.
func TestJobPanics(t *testing.T) {
	var logged bytes.Buffer
	j := newJobs(time.Now, slog.New(slog.NewTextHandler(&logged, nil)))
	job, err := j.start("verify", "token:a", jobPath, func(context.Context) (any, error) {
		panic("value-from-a-client")
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := j.close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got, _ := j.get(job.ID); got.State != JobFailed || got.Result != nil || got.FinishedAt.IsZero() {
		t.Errorf("after the panic: %+v", got)
	}
	if !strings.Contains(logged.String(), "stack=") || strings.Contains(logged.String(), "value-from-a-client") {
		t.Errorf("log: %s", logged.String())
	}
}

func TestJobsPrune(t *testing.T) {
	c := &jobClock{t: time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)}
	j := newJobs(c.now, slog.New(slog.DiscardHandler))
	done := func(context.Context) (any, error) { return nil, nil }
	first, err := j.start("a", "x", jobPath, done)
	if err != nil {
		t.Fatal(err)
	}
	j.wg.Wait()
	c.t = c.t.Add(jobKeep)
	if _, err := j.start("a", "x", jobPath, done); err != nil {
		t.Fatal(err)
	}
	if _, ok := j.get(first.ID); ok {
		t.Error("a job older than a day was kept")
	}
	j.wg.Wait()
	for range maxJobs + 10 {
		if _, err := j.start("a", "x", jobPath, done); err != nil {
			t.Fatal(err)
		}
		j.wg.Wait()
	}
	if len(j.byID) > maxJobs || len(j.order) != len(j.byID) {
		t.Errorf("%d jobs kept, %d in order", len(j.byID), len(j.order))
	}
}

func TestJobsCloseWaits(t *testing.T) {
	j := newJobs(time.Now, slog.New(slog.DiscardHandler))
	release := make(chan struct{})
	if _, err := j.start("a", "x", jobPath, func(context.Context) (any, error) {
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
