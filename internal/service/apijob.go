// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"
)

// Job limits (docs/concepts/08-api.md, "Jobs").
const (
	// jobKeep is how long a node keeps a finished job.
	jobKeep = 24 * time.Hour
	// maxJobs bounds the jobs a node keeps; one job of a kind runs at a time, so this is a day of jobs that end
	// within about 15 minutes each.
	maxJobs = 100
)

// The states of a job.
const (
	JobRunning = "running"
	JobDone    = "done"
	JobFailed  = "failed"
)

// The reasons of a failed job. Each is a fixed text: the cause of a failure is in the log of the node, never in an
// answer.
const (
	// JobTimeLimit: the job ran longer than the time limit of its kind.
	JobTimeLimit = "time-limit"
	// JobStopped: the node stopped while the job ran.
	JobStopped = "node-stopping"
	// JobDatabase: the database could not be read. Every job reads the database, so this is any other error.
	JobDatabase = "database-unavailable"
	// JobInternal: the job hit a bug and panicked.
	JobInternal = "internal"
)

// Job is the state of a job on the node that runs it. It is node state.
type Job struct {
	ID         string
	Kind       string
	State      string
	StartedAt  time.Time
	StartedBy  string
	FinishedAt time.Time
	// Reason is one of the reasons of a failed job; set when the state is failed.
	Reason string
	// Result is what the job found; set when the state is done.
	Result any
	// progress is what the job counted so far, such as the entries a chain check checked.
	progress *atomic.Int64
}

// Progress is what the job counted so far.
func (j Job) Progress() int64 {
	if j.progress == nil {
		return 0
	}
	return j.progress.Load()
}

// jobFunc is the work of a job. It counts its progress in progress and ends when ctx ends.
type jobFunc func(ctx context.Context, progress *atomic.Int64) (any, error)

// jobs runs at most one job of a kind at a time and keeps each finished one for jobKeep.
type jobs struct {
	mu      sync.Mutex
	byID    map[string]*Job
	order   []string // ids, the oldest first
	running map[string]string
	now     func() time.Time
	log     *slog.Logger
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

func newJobs(now func() time.Time, log *slog.Logger) *jobs {
	ctx, cancel := context.WithCancel(context.Background())
	return &jobs{byID: map[string]*Job{}, running: map[string]string{}, now: now, log: log, ctx: ctx,
		cancel: cancel}
}

// errJobRunning returns job-running with the id of the running job of the kind; path makes its path.
func errJobRunning(path string) error {
	return &Problem{Code: ProblemJobRunning, Existing: path,
		Detail: "a job of this kind runs on this node already; read its result at the path in existing, then " +
			"start another"}
}

// start runs fn as a job of kind for the actor by, for at most limit. A job of the same kind that still runs gets
// job-running; path turns its id into the path of its result.
func (j *jobs) start(kind, by string, limit time.Duration, path func(id string) string, fn jobFunc) (Job, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if id, ok := j.running[kind]; ok {
		return Job{}, errJobRunning(path(id))
	}
	if j.ctx.Err() != nil {
		return Job{}, NewProblem(ProblemUnavailable, "this node is stopping; start the job on another node")
	}
	// The id is random, so a job is never found by counting; it is not a secret.
	id := rand.Text()
	now := j.now()
	j.prune(now)
	job := &Job{ID: id, Kind: kind, State: JobRunning, StartedAt: now.UTC(), StartedBy: by,
		progress: &atomic.Int64{}}
	j.byID[id] = job
	j.order = append(j.order, id)
	j.running[kind] = id
	j.wg.Go(func() {
		ctx, cancel := context.WithTimeout(j.ctx, limit)
		defer cancel()
		result, err := j.run(ctx, fn, job.progress)
		j.mu.Lock()
		defer j.mu.Unlock()
		delete(j.running, kind)
		job.FinishedAt = j.now().UTC()
		if err != nil {
			job.State, job.Reason = JobFailed, j.reason(ctx, err)
			return
		}
		job.State, job.Result = JobDone, result
	})
	return *job, nil
}

// reason returns the reason of a job that failed with err and ran with ctx.
func (j *jobs) reason(ctx context.Context, err error) string {
	switch {
	case errors.Is(err, errJobPanic):
		return JobInternal
	case j.ctx.Err() != nil:
		return JobStopped
	case ctx.Err() != nil:
		return JobTimeLimit
	}
	return JobDatabase
}

// run calls fn and turns a panic into a failed job: a job runs outside any request, so nothing else would recover
// it, and a panic would stop the node. Only the stack is logged; the panic value may hold text from a client or
// an upstream.
func (j *jobs) run(ctx context.Context, fn jobFunc, progress *atomic.Int64) (result any, err error) {
	defer func() {
		if recover() != nil {
			j.log.Error("an API job panicked; it is marked failed", "stack", string(debug.Stack()))
			result, err = nil, errJobPanic
		}
	}()
	return fn(ctx, progress)
}

// errJobPanic is the error of a job that panicked.
var errJobPanic = errors.New("the job panicked")

// get returns the job with id as it is now, or false when this node has no such job.
func (j *jobs) get(id string) (Job, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	job, ok := j.byID[id]
	if !ok {
		return Job{}, false
	}
	return *job, true
}

// prune drops finished jobs that are older than jobKeep, and the oldest finished ones over maxJobs.
func (j *jobs) prune(now time.Time) {
	keep := j.order[:0]
	for i, id := range j.order {
		job := j.byID[id]
		finished := job.State != JobRunning
		over := len(j.order)-i >= maxJobs
		if finished && (now.Sub(job.FinishedAt) >= jobKeep || over) {
			delete(j.byID, id)
			continue
		}
		keep = append(keep, id)
	}
	j.order = keep
}

// close cancels the jobs that run and waits for them until ctx ends.
func (j *jobs) close(ctx context.Context) error {
	j.cancel()
	done := make(chan struct{})
	go func() {
		j.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
