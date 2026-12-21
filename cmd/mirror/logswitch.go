// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
)

// logSwitch is the handler of the log of a node: log.level and log.format change with a reload, while every
// package keeps the logger it got at the start (docs/use/config-reference.md, How a change takes effect).
type logSwitch struct {
	root *atomic.Pointer[slog.Handler]
	// steps are the WithAttrs and WithGroup calls on the way from the root, applied to the root in force.
	steps []func(slog.Handler) slog.Handler
}

func newLogSwitch(h slog.Handler) logSwitch {
	l := logSwitch{root: &atomic.Pointer[slog.Handler]{}}
	l.root.Store(&h)
	return l
}

// set puts the handler h in force for every logger of the switch.
func (l logSwitch) set(h slog.Handler) { l.root.Store(&h) }

func (l logSwitch) current() slog.Handler {
	h := *l.root.Load()
	for _, step := range l.steps {
		h = step(h)
	}
	return h
}

// Enabled asks the root: WithAttrs and WithGroup do not change the level.
func (l logSwitch) Enabled(ctx context.Context, level slog.Level) bool {
	return (*l.root.Load()).Enabled(ctx, level)
}

func (l logSwitch) Handle(ctx context.Context, r slog.Record) error {
	return l.current().Handle(ctx, r)
}

func (l logSwitch) WithAttrs(attrs []slog.Attr) slog.Handler {
	return l.with(func(h slog.Handler) slog.Handler { return h.WithAttrs(attrs) })
}

func (l logSwitch) WithGroup(name string) slog.Handler {
	return l.with(func(h slog.Handler) slog.Handler { return h.WithGroup(name) })
}

func (l logSwitch) with(step func(slog.Handler) slog.Handler) slog.Handler {
	return logSwitch{root: l.root, steps: append(slices.Clip(l.steps), step)}
}

// swapHandler is the handler of a port whose routes a reload builds again: public_url, web_ui, and api replace the
// routes of the port as a whole. A request takes the routes in force when it starts.
type swapHandler struct{ h atomic.Pointer[http.Handler] }

func newSwapHandler(h http.Handler) *swapHandler {
	s := &swapHandler{}
	s.set(h)
	return s
}

func (s *swapHandler) set(h http.Handler) { s.h.Store(&h) }

func (s *swapHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	(*s.h.Load()).ServeHTTP(w, r)
}

// reloadLock lets one reload at a time change the node. Unlike a sync.Mutex, LockContext gives up when its context
// ends, so a stop is never held past its time by a reload. The zero value is unlocked.
type reloadLock struct {
	once sync.Once
	ch   chan struct{}
}

func (l *reloadLock) slot() chan struct{} {
	l.once.Do(func() { l.ch = make(chan struct{}, 1) })
	return l.ch
}

func (l *reloadLock) Lock() { l.slot() <- struct{}{} }

func (l *reloadLock) Unlock() { <-l.slot() }

// LockContext takes the lock, or returns the error of ctx when it ends first.
func (l *reloadLock) LockContext(ctx context.Context) error {
	// A free lock is taken also when ctx has ended: select picks at random among ready cases.
	select {
	case l.slot() <- struct{}{}:
		return nil
	default:
	}
	select {
	case l.slot() <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
