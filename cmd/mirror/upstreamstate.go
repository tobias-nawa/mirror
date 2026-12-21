// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"net/http"
	"reflect"
	"sync"
	"time"

	"github.com/tobias-nawa/mirror/internal/service"
)

// upstreamHealth records the fetches of this node from the upstream of each mirror, for the upstream state of
// listMirrors and getMirror (UpstreamState of api/openapi.yaml). It is node state: a restart starts without a
// record. It is safe for concurrent use.
type upstreamHealth struct {
	now     func() time.Time
	mu      sync.Mutex
	fetches map[string]service.UpstreamFetch
	// wrapped is the doer of each mirror with its record, so that a reload that keeps a doer keeps its wrapper too.
	wrapped map[string]*healthDoer
}

func newUpstreamHealth(now func() time.Time) *upstreamHealth {
	return &upstreamHealth{now: now, fetches: map[string]service.UpstreamFetch{}, wrapped: map[string]*healthDoer{}}
}

// record records a fetch from the upstream of name: served is false for a fetch that did not reach the upstream or
// got a server error.
func (h *upstreamHealth) record(name string, served bool) {
	now := h.now()
	h.mu.Lock()
	defer h.mu.Unlock()
	f, sent := h.fetches[name]
	switch {
	case served:
		f = service.UpstreamFetch{OK: true, Last: now}
	case !sent || f.OK:
		f.OK, f.Since = false, now
	}
	h.fetches[name] = f
}

// get is the service.UpstreamHealth of the node.
func (h *upstreamHealth) get(name string) (service.UpstreamFetch, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	f, sent := h.fetches[name]
	return f, sent
}

// wrap returns the doers with each fetch recorded under the name of its mirror. Without a record, as in a test of
// one part of the node, it returns doers.
func (h *upstreamHealth) wrap(doers map[string]service.Doer) map[string]service.Doer {
	if h == nil {
		return doers
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make(map[string]service.Doer, len(doers))
	wrapped := make(map[string]*healthDoer, len(doers))
	for name, d := range doers {
		w := h.wrapped[name]
		if w == nil || !same(w.d, d) {
			w = &healthDoer{name: name, d: d, h: h}
		}
		out[name], wrapped[name] = w, w
	}
	h.wrapped = wrapped
	return out
}

// healthDoer is the doer of one mirror that records each fetch.
type healthDoer struct {
	name string
	d    service.Doer
	h    *upstreamHealth
}

func (w *healthDoer) Do(req *http.Request) (*http.Response, error) {
	resp, err := w.d.Do(req)
	// A request that its client ended says nothing about the upstream.
	if req.Context().Err() == nil {
		w.h.record(w.name, err == nil && resp.StatusCode < http.StatusInternalServerError)
	}
	return resp, err
}

// CloseIdleConnections closes the idle connections of the doer it wraps, when it keeps any.
func (w *healthDoer) CloseIdleConnections() {
	if c, ok := w.d.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

// same reports whether a and b are one doer. A doer of a type that cannot be compared, such as a function of a
// test, is never the same.
func same(a, b service.Doer) bool {
	t := reflect.TypeOf(a)
	return t == reflect.TypeOf(b) && t.Comparable() && a == b
}
