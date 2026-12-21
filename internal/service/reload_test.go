// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"maps"
	"net/http"
	"sync"
	"testing"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// withMirror returns a copy of the settings of e with one more mirror, name, that allows pulls without a token, and
// the upstream clients for both.
func (e *env) withMirror(name string) (*config.Settings, map[string]Doer) {
	next := *e.settings
	next.Mirrors = maps.Clone(e.settings.Mirrors)
	next.Mirrors[name] = &config.Mirror{Type: e.adapter.typ, Upstream: e.up.URL, UpstreamAuth: "none",
		PullWithoutToken: true}
	return &next, map[string]Doer{"main": e.up.anyHost(), name: e.up.anyHost()}
}

func TestCoreReload(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "demo-1.0.tar.gz", content: "one"}}})
	second := func() int {
		status, _ := send(t, e.core, e.adapter, ecosystem.Pull{Mirror: "second", Method: http.MethodGet,
			Path: "file/demo@1.0/demo-1.0.tar.gz"}, "")
		return status
	}
	next, doers := e.withMirror("second")
	commit, err := e.core.PrepareReload(next, doers)
	if err != nil {
		t.Fatal(err)
	}
	// An unknown mirror allows no pull without a token.
	if status := second(); status != http.StatusUnauthorized {
		t.Errorf("before the commit: %d", status)
	}
	commit()
	if status := second(); status != http.StatusOK {
		t.Errorf("after the commit: %d", status)
	}
	// A mirror without an upstream client refuses the whole reload, and the mirrors in force stay.
	delete(doers, "second")
	if commit, err := e.core.PrepareReload(next, doers); err == nil || commit != nil {
		t.Errorf("PrepareReload without a client = %v", err)
	}
	if status := second(); status != http.StatusOK {
		t.Errorf("after a refused reload: %d", status)
	}
}

// TestCoreReloadUnderLoad runs requests while reloads put two settings in force in turn. Run it with -race: every
// request must see one of the two, and none may race the swap.
func TestCoreReloadUnderLoad(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	e.publish("demo", ver{v: "1.0", published: old, files: []upFile{{name: "demo-1.0.tar.gz", content: "one"}}})
	with, withDoers := e.withMirror("second")
	without := e.settings
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				status, _ := send(t, e.core, e.adapter, ecosystem.Pull{Mirror: "second", Method: http.MethodGet,
					Path: "file/demo@1.0/demo-1.0.tar.gz"}, "")
				if status != http.StatusOK && status != http.StatusUnauthorized {
					t.Errorf("status %d", status)
				}
			}
		})
	}
	for i := range 50 {
		s, doers := with, withDoers
		if i%2 == 1 {
			s, doers = without, map[string]Doer{"main": e.up.anyHost()}
		}
		commit, err := e.core.PrepareReload(s, doers)
		if err != nil {
			t.Fatal(err)
		}
		commit()
	}
	close(stop)
	wg.Wait()
}

func TestAPIReload(t *testing.T) {
	x := newAPITest(t, false, nil)
	s := config.Defaults()
	for _, rate := range []int{0, 1001} {
		s.API.RateLimit = rate
		if commit, err := x.api.PrepareReload(s); err == nil || commit != nil {
			t.Errorf("rate %d: %v", rate, err)
		}
	}
	if x.api.rate.take("t", 1, x.clock) != 0 {
		t.Fatal("the first request was limited")
	}
	s.API.RateLimit = 2
	commit, err := x.api.PrepareReload(s)
	if err != nil {
		t.Fatal(err)
	}
	commit()
	if x.api.rate.rate != 2 || x.api.rate.burst != 10 || x.api.rate.m["t"].tokens > 10 {
		t.Errorf("after the reload: rate %v, burst %v, tokens %v", x.api.rate.rate, x.api.rate.burst,
			x.api.rate.m["t"].tokens)
	}
}
