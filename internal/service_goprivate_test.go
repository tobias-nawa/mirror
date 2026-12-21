// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"context"
	"net/http"
	"sync"
	"testing"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/ecosystem/gomod"
)

// countingSums records every lookup in the checksum database.
type countingSums struct {
	inner *goSums
	mu    sync.Mutex
	asked []string
}

func (c *countingSums) Lookup(ctx context.Context, module, version string) ([]byte, error) {
	c.mu.Lock()
	c.asked = append(c.asked, module+"@"+version)
	c.mu.Unlock()
	return c.inner.Lookup(ctx, module, version)
}

type privateGoWorld struct {
	goWorld
	cs *countingSums
}

func (w privateGoWorld) adapter(*fakeUpstream) ecosystem.Adapter {
	return gomod.New(gomod.Options{Sums: w.cs})
}

// TestServiceGoPrivateNotLookedUp checks decision 0042: a module in a private namespace that the mirror serves is
// never looked up in the checksum database. Its first download decides its hash record.
func TestServiceGoPrivateNotLookedUp(t *testing.T) {
	t.Parallel()
	gw := newGoWorld(t)
	w := privateGoWorld{goWorld: gw, cs: &countingSums{inner: gw.sums}}
	e := newE2E(t, "go", w, func(s *config.Settings) {
		s.Types["go"] = &config.TypeSettings{PrivateNamespaces: []string{"example.com/corp"}}
		s.Mirrors["main"].Policy.ServePrivateNamespaces = []string{"example.com/corp"}
	})
	pkg, v := w.pkg("corp"), w.version("1.0.0")
	w.publish(e.up, pkg, []release{{v, old, w.content(pkg, v, "a"), false}})
	gw.sums.mu.Lock()
	clear(gw.sums.records)
	gw.sums.mu.Unlock()
	e.want(w.file(pkg, v), http.StatusOK, "")
	if len(w.cs.asked) > 0 {
		t.Errorf("the private module went to the checksum database: %v", w.cs.asked)
	}
}
