// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// TestFlightsStopWithoutWaiters: a download whose only waiting request went away stops after the grace time.
func TestFlightsStopWithoutWaiters(t *testing.T) {
	fs := newFlights(Limits{FileTimeout: time.Minute, DownloadGrace: 10 * time.Millisecond, MaxDownloads: 4})
	stopped := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})
	result := make(chan outcome, 1)
	go func() {
		result <- fs.do(ctx, "k", func(fctx context.Context) outcome {
			close(started)
			<-fctx.Done()
			close(stopped)
			return fail("stopped", "")
		})
	}()
	<-started
	cancel()
	if out := <-result; out.fail.code != ecosystem.CodeUpstreamUnavailable {
		t.Errorf("the canceled request got %+v", out.fail)
	}
	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		t.Fatal("the download runs on without a waiting request")
	}
}

// TestFlightsGraceKeepsDownload: a request that joins within the grace time keeps the download running.
func TestFlightsGraceKeepsDownload(t *testing.T) {
	fs := newFlights(Limits{FileTimeout: time.Minute, DownloadGrace: time.Hour, MaxDownloads: 4})
	release, started := make(chan struct{}), make(chan struct{})
	fn := func(fctx context.Context) outcome {
		close(started)
		select {
		case <-release:
			return fail("done", "")
		case <-fctx.Done():
			return fail("stopped", "")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { fs.do(ctx, "k", fn) }()
	<-started
	cancel()
	result := make(chan outcome, 1)
	go func() { result <- fs.do(context.Background(), "k", fn) }()
	time.Sleep(20 * time.Millisecond)
	close(release)
	if out := <-result; out.fail.code != "done" {
		t.Errorf("the second request got %+v", out.fail)
	}
}

// TestFlightsCap: a download beyond MaxDownloads waits for a slot, and fails when its time limit ends first.
func TestFlightsCap(t *testing.T) {
	fs := newFlights(Limits{FileTimeout: 50 * time.Millisecond, DownloadGrace: time.Hour, MaxDownloads: 1})
	release, started := make(chan struct{}), make(chan struct{})
	go fs.do(context.Background(), "a", func(context.Context) outcome {
		close(started)
		<-release
		return outcome{}
	})
	<-started
	var ran atomic.Bool
	out := fs.do(context.Background(), "b", func(context.Context) outcome { ran.Store(true); return outcome{} })
	close(release)
	if ran.Load() || out.fail == nil || out.fail.code != ecosystem.CodeUpstreamUnavailable {
		t.Errorf("a download beyond the cap: ran %v, outcome %+v", ran.Load(), out.fail)
	}
}
