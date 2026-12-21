// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/store"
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

// fixedApplier answers every Apply with err, after it ran stored and write with the settings s.
type fixedApplier struct {
	s   *config.Settings
	err error
}

func (f fixedApplier) Apply(ctx context.Context, stored func(context.Context) (config.Stored, error),
	write func(old, next *config.Settings) error) error {
	if f.err != nil {
		return f.err
	}
	if _, err := stored(ctx); err != nil {
		return err
	}
	return write(f.s, f.s)
}

func (f fixedApplier) Hold(_ context.Context, fn func(*config.Settings) error) error {
	if f.err != nil {
		return f.err
	}
	return fn(f.s)
}

func TestApply(t *testing.T) {
	noop := func(context.Context) (config.Stored, error) { return config.Stored{}, nil }
	write := func(_, _ *config.Settings) error { return nil }
	x := newAPITest(t, false, nil)
	if err := x.api.Apply(context.Background(), noop, write); AsProblem(err).Code != ProblemInternal {
		t.Errorf("without an applier: %v", err)
	}
	for _, c := range []struct {
		err  error
		want string
	}{
		{nil, ""},
		{NewProblem(ProblemPinned, "x"), ProblemPinned},
		{context.DeadlineExceeded, ""},
		{&Refused{Msg: "no"}, ProblemInvalidRequest},
		{config.ErrorList{{File: "/etc/m.toml", Msg: "one."}, {File: "/etc/m.toml", Msg: "two."}},
			ProblemInvalidRequest},
		{&config.Error{File: "/etc/m.toml", Msg: "one."}, ProblemInvalidRequest},
		{errors.New("disk"), ProblemInternal},
	} {
		x := newAPITest(t, false, func(o *APIOptions) { o.Applier = fixedApplier{s: config.Defaults(), err: c.err} })
		err := x.api.Apply(context.Background(), noop, write)
		got := ""
		if p := (*Problem)(nil); errors.As(err, &p) {
			got = p.Code
		}
		if got != c.want || err != nil && strings.Contains(err.Error(), "/etc") {
			t.Errorf("%v: %v, want %q", c.err, err, c.want)
		}
	}
	hold := func(*config.Settings) error { return nil }
	if err := x.api.Hold(context.Background(), hold); AsProblem(err).Code != ProblemInternal {
		t.Errorf("Hold without an applier: %v", err)
	}
	held := newAPITest(t, false, func(o *APIOptions) { o.Applier = fixedApplier{s: config.Defaults()} })
	if err := held.api.Hold(context.Background(), hold); err != nil {
		t.Errorf("Hold: %v", err)
	}
	if (&Refused{Msg: "no"}).Error() != "no" {
		t.Error("Refused.Error")
	}
}

func TestStoredState(t *testing.T) {
	settings := func(context.Context) ([]store.Setting, error) {
		return []store.Setting{{Key: "feed.max_age", Value: `"1h"`}}, nil
	}
	namespaces := func(context.Context) ([]store.Namespace, error) {
		return []store.Namespace{{Type: "npm", Namespace: "@a/*"}, {Type: "npm", Namespace: "@b/*"}}, nil
	}
	st, err := StoredState(context.Background(), settings, namespaces)
	if err != nil || st.Settings["feed.max_age"] != `"1h"` || len(st.Namespaces["npm"]) != 2 {
		t.Errorf("%+v, %v", st, err)
	}
	fail := errors.New("read")
	if _, err := StoredState(context.Background(), func(context.Context) ([]store.Setting, error) {
		return nil, fail
	}, namespaces); !errors.Is(err, fail) {
		t.Errorf("settings: %v", err)
	}
	if _, err := StoredState(context.Background(), settings, func(context.Context) ([]store.Namespace, error) {
		return nil, fail
	}); !errors.Is(err, fail) {
		t.Errorf("namespaces: %v", err)
	}
}

func TestAppendAuditParts(t *testing.T) {
	x := newAPITest(t, true, func(o *APIOptions) { o.MaxEntries = 5 })
	if x.api.MaxEntries() != 5 {
		t.Errorf("MaxEntries %d", x.api.MaxEntries())
	}
	tok := issue(t, x.m, auth.TokenRequest{Kind: auth.APIToken, Name: "t", Port: auth.AdminPort,
		Scopes: []auth.Scope{auth.PolicyWrite}})
	who, err := x.api.Authenticate(addrCtx("192.0.2.1"), bearer(AdminAPIPort, tok))
	if err != nil {
		t.Fatal(err)
	}
	for _, port := range []APIPort{AdminAPIPort, UserAPIPort} {
		who.port = port
		err = x.st.WriteAgreed(context.Background(), func(tx *store.Agreed) error {
			return x.api.AppendAuditParts(context.Background(), tx, who, audit.Event{Kind: audit.SettingChange,
				Changes: []audit.Change{{Key: "feed.max_age", Old: `"24h"`, New: `"1h"`}}})
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	rows, err := x.st.AuditEntries(context.Background(), store.AuditFilter{}, store.AuditPage{Limit: 2})
	if err != nil || len(rows) != 2 || rows[0].Kind != "setting.change" || rows[0].Port != "user" {
		t.Errorf("%+v, %v", rows, err)
	}
}
