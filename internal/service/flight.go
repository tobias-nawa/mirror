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
// download (step 1 of the write path in docs/concepts/09-storage-and-cache.md).
type flights struct {
	mu sync.Mutex
	m  map[string]*flight
}

type flight struct {
	done chan struct{}
	out  outcome
}

// do runs fn once for key and returns its outcome to every caller that asks while it runs. fn runs in a goroutine
// of its own with its own time limit, so a client that goes away does not stop the download for the others; a
// caller whose context ends stops waiting.
func (fs *flights) do(ctx context.Context, key string, limit time.Duration,
	fn func(context.Context) outcome) outcome {
	fs.mu.Lock()
	f, running := fs.m[key]
	if !running {
		f = &flight{done: make(chan struct{})}
		fs.m[key] = f
	}
	fs.mu.Unlock()
	if !running {
		go fs.run(context.WithoutCancel(ctx), key, limit, f, fn)
	}
	select {
	case <-f.done:
		return f.out
	case <-ctx.Done():
		return fail(ecosystem.CodeUpstreamUnavailable, "the request ended before the download did; retry")
	}
}

func (fs *flights) run(ctx context.Context, key string, limit time.Duration, f *flight,
	fn func(context.Context) outcome) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	defer func() {
		// A panic in a download must not end the process or leave the waiters waiting.
		if v := recover(); v != nil {
			f.out = fail(ecosystem.CodeUpstreamUnavailable, "the download failed; retry later")
		}
		fs.mu.Lock()
		delete(fs.m, key)
		fs.mu.Unlock()
		close(f.done)
	}()
	f.out = fn(ctx)
}
