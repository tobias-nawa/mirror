// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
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

// reloadEntries returns the config.reload entries of st with their details.
func reloadEntries(t *testing.T, e *env) []map[string]json.RawMessage {
	t.Helper()
	var out []map[string]json.RawMessage
	for _, x := range e.entries() {
		if x.Kind != string(audit.ConfigReload) {
			continue
		}
		var d map[string]json.RawMessage
		if err := json.Unmarshal(x.Details, &d); err != nil {
			t.Fatal(err)
		}
		if x.Actor != "local:alice" || x.Port != "local" {
			t.Errorf("entry by %s on %s", x.Actor, x.Port)
		}
		out = append(out, d)
	}
	return out
}

func TestRecordReload(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	log, err := audit.New(context.Background(), e.st, "node-1")
	if err != nil {
		t.Fatal(err)
	}
	r := Reload{Time: testNow, Actor: audit.Local("alice", "1000"), File: "/etc/mirror/mirror.toml",
		Notes:   []audit.Note{{Name: "uid", Value: "1000"}, {Name: "pid", Value: "42"}},
		Changes: []config.Change{{Key: "policy.cooldown", Old: `"3d"`, New: `"7d"`}}}
	if err := RecordReload(context.Background(), e.st, log, r); err != nil {
		t.Fatal(err)
	}
	got := reloadEntries(t, e)
	if len(got) != 1 || !strings.Contains(string(got[0]["changes"]), `"key":"policy.cooldown","old":"\"3d\""`) ||
		!strings.HasPrefix(string(got[0]["notes"]), `[{"name":"uid","value":"1000"},{"name":"pid","value":"42"},`+
			`{"name":"file","value":"/etc/mirror/mirror.toml"},{"name":"keys","value":"1"}`) {
		t.Errorf("entries = %s", got)
	}
	// Many changes go into several entries, all at once.
	r.Changes = nil
	for i := range 300 {
		r.Changes = append(r.Changes, config.Change{Key: fmt.Sprintf("mirrors.m%03d.upstream", i), Old: "not set",
			New: `"https://registry.example/` + strings.Repeat("x", 60) + `"`})
	}
	if err := RecordReload(context.Background(), e.st, log, r); err != nil {
		t.Fatal(err)
	}
	got = reloadEntries(t, e)[1:]
	if len(got) < 2 || !strings.Contains(string(got[0]["notes"]), fmt.Sprintf(`"part","value":"1/%d"`, len(got))) {
		t.Errorf("%d entries for 300 changes", len(got))
	}
	keys := 0
	for _, d := range got {
		keys += strings.Count(string(d["changes"]), `"key"`)
	}
	if keys != 300 {
		t.Errorf("%d changes in the entries", keys)
	}
}

func TestRecordReloadRefuses(t *testing.T) {
	e := newEnv(t, "pypi", nil)
	log, err := audit.New(context.Background(), e.st, "node-1")
	if err != nil {
		t.Fatal(err)
	}
	r := Reload{Time: testNow, Actor: audit.Local("alice", "1000")}
	for name, c := range map[string]struct {
		change config.Change
		want   error
	}{
		"a token in a value": {config.Change{Key: "policy.reason", New: "mirror_" + "pull_abc"}, audit.ErrSecret},
		"too large":          {config.Change{Key: "policy.reason", New: strings.Repeat("x", audit.MaxDetails)}, nil},
	} {
		r.Changes = []config.Change{{Key: "policy.cooldown", Old: `"3d"`, New: `"7d"`}, c.change}
		err := RecordReload(context.Background(), e.st, log, r)
		if err == nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got := reloadEntries(t, e); len(got) != 0 {
		t.Errorf("a refused record wrote %d entries", len(got))
	}
	// A reload without changes is one entry without changes.
	r.Changes = nil
	r.Time = time.Now()
	if err := RecordReload(context.Background(), e.st, log, r); err != nil {
		t.Fatal(err)
	}
	if got := reloadEntries(t, e); len(got) != 1 || got[0]["changes"] != nil {
		t.Errorf("entries = %s", got)
	}
}
