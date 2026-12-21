// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"sync"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// flights runs one download per file at a time: a request for a file that is being downloaded waits for that
// download (step 1 of the write path in docs/concepts/09-storage-and-cache.md). At most MaxDownloads run at once,
// and a download whose every waiting request went away stops after the grace time.
type flights struct {
	mu    sync.Mutex
	m     map[string]*flight
	slots chan struct{}
	limit time.Duration
	grace time.Duration
	// closed refuses new downloads; running counts the downloads that have not ended.
	closed  bool
	running sync.WaitGroup
}

type flight struct {
	done    chan struct{}
	out     outcome
	waiters int
	cancel  context.CancelFunc
}

func newFlights(lim Limits) *flights {
	return &flights{m: make(map[string]*flight), slots: make(chan struct{}, lim.MaxDownloads),
		limit: lim.FileTimeout, grace: lim.DownloadGrace}
}

// do runs fn once for key and returns its outcome to every caller that asks while it runs. fn runs in a goroutine
// of its own with its own time limit, so a client that goes away does not stop the download for the others; a
// caller whose context ends stops waiting.
func (fs *flights) do(ctx context.Context, key string, fn func(context.Context) outcome) outcome {
	fs.mu.Lock()
	f, running := fs.m[key]
	if !running && fs.closed {
		fs.mu.Unlock()
		return fail(ecosystem.CodeUpstreamUnavailable, "mirror is stopping and starts no download; retry later")
	}
	if !running {
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fs.limit)
		f = &flight{done: make(chan struct{}), cancel: cancel}
		fs.m[key] = f
		fs.running.Add(1)
		go fs.run(fctx, key, f, fn)
	}
	f.waiters++
	fs.mu.Unlock()
	defer fs.leave(f)
	select {
	case <-f.done:
		return f.open()
	case <-ctx.Done():
		return fail(ecosystem.CodeUpstreamUnavailable, "the request ended before the download did; retry")
	}
}

// leave counts a waiter out. The last one starts the grace time, after which a download nobody waits for stops.
func (fs *flights) leave(f *flight) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	f.waiters--
	select {
	case <-f.done:
		if f.waiters == 0 && f.out.pass != nil {
			f.out.pass.Close()
		}
		return
	default:
	}
	if f.waiters > 0 {
		return
	}
	time.AfterFunc(fs.grace, func() {
		fs.mu.Lock()
		defer fs.mu.Unlock()
		if f.waiters == 0 {
			f.cancel()
		}
	})
}

func (fs *flights) run(ctx context.Context, key string, f *flight, fn func(context.Context) outcome) {
	defer fs.running.Done()
	defer f.cancel()
	defer func() {
		// A panic in a download must not end the process or leave the waiters waiting.
		if v := recover(); v != nil {
			f.out = fail(ecosystem.CodeUpstreamUnavailable, "the download failed; retry later")
		}
		fs.mu.Lock()
		delete(fs.m, key)
		if f.waiters == 0 && f.out.pass != nil {
			// Nobody waits for the file that is served without being stored.
			f.out.pass.Close()
		}
		close(f.done)
		fs.mu.Unlock()
	}()
	select {
	case fs.slots <- struct{}{}:
		defer func() { <-fs.slots }()
	case <-ctx.Done():
		f.out = fail(ecosystem.CodeUpstreamUnavailable, "mirror runs too many downloads now; retry later")
		return
	}
	f.out = fn(ctx)
}

// close refuses new downloads and waits for the running ones until ctx ends. Then it cancels what is left, waits
// until those downloads have given up their temp files, and returns the error of ctx. A request that waits for a
// running download still gets its outcome.
func (fs *flights) close(ctx context.Context) error {
	fs.mu.Lock()
	fs.closed = true
	fs.mu.Unlock()
	done := make(chan struct{})
	go func() {
		fs.running.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
	}
	fs.mu.Lock()
	for _, f := range fs.m {
		f.cancel()
	}
	fs.mu.Unlock()
	<-done
	return ctx.Err()
}

// open returns the outcome for one waiting request, with a file of its own when the file is served without being
// stored.
func (f *flight) open() outcome {
	out := f.out
	if out.pass == nil {
		return out
	}
	file, err := out.pass.Open()
	if err != nil {
		return fail(codeStorageFull, msgStorage)
	}
	out.file = file
	return out
}
