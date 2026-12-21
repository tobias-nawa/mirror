// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package packages

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

var start = time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)

// fakeDecider serves every version except those in blocked, and blocks those with cooldown-active. It is a
// ManyDecider, a Reporter, and a PrivateNamer.
type fakeDecider struct{ f *fixture }

func (d fakeDecider) StoredDecision(_ context.Context, _, _, _, version string) (policy.Decision, error) {
	if d.f.decideErr != nil {
		return policy.Decision{}, d.f.decideErr
	}
	if d.f.blocked[version] {
		return policy.Decision{Action: policy.ActionBlock, Code: policy.CodeCooldownActive,
			Until: d.f.now.Add(time.Hour)}, nil
	}
	return policy.Decision{Action: policy.ActionServe, Code: policy.CodeOK}, nil
}

func (d fakeDecider) StoredDecisions(ctx context.Context, mirror, pkg, raw string, versions []string) (
	[]policy.Decision, error) {
	d.f.many++
	out := make([]policy.Decision, len(versions))
	for i, v := range versions {
		dec, err := d.StoredDecision(ctx, mirror, pkg, raw, v)
		if err != nil {
			return nil, err
		}
		out[i] = dec
	}
	return out, nil
}

func (d fakeDecider) FeedReports(context.Context, string, string, string) (policy.Feed, []string, error) {
	return d.f.feed, d.f.reports, d.f.feedErr
}

func (d fakeDecider) InPrivateNamespace(_, pkg string) bool { return strings.HasPrefix(pkg, "@corp/") }

// oneDecider is a Decider and nothing more, so DecideAll asks for each version.
type oneDecider struct{ f *fixture }

func (d oneDecider) StoredDecision(ctx context.Context, mirror, pkg, raw, version string) (policy.Decision,
	error) {
	if version == "0.0.1" {
		return policy.Decision{}, service.ErrNotSeen
	}
	return fakeDecider(d).StoredDecision(ctx, mirror, pkg, raw, version)
}

type fixture struct {
	t         testing.TB
	ctx       context.Context
	st        *store.Store
	api       *service.API
	ops       *Ops
	now       time.Time
	logs      bytes.Buffer
	settings  *config.Settings
	blocked   map[string]bool
	decideErr error
	feed      policy.Feed
	reports   []string
	feedErr   error
	many      int

	reader, nobody service.APICaller
}

func newFixture(t testing.TB) *fixture { return newFixtureWith(t, nil) }

// newFixtureWith makes a node with the mirrors npm-main and pypi-main; decider nil is fakeDecider.
func newFixtureWith(t testing.TB, decider func(*fixture) service.Decider) *fixture {
	t.Helper()
	f := &fixture{t: t, now: start, blocked: map[string]bool{}}
	f.ctx = service.WithClientAddress(context.Background(), netip.MustParseAddr("192.0.2.1"))
	dir := t.TempDir()
	key := filepath.Join(dir, "database.key")
	if err := store.CreateKey(key); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "db", "mirror.db"), key, store.Options{Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	f.st = st
	log, err := audit.New(f.ctx, st, "node-1")
	if err != nil {
		t.Fatal(err)
	}
	m, err := auth.NewManager(st, auth.DefaultSettings(), service.AuthAudit(log))
	if err != nil {
		t.Fatal(err)
	}
	f.settings = config.Defaults()
	f.settings.Mirrors = map[string]*config.Mirror{"npm-main": {Type: "npm"}, "pypi-main": {Type: "pypi"}}
	var d service.Decider = fakeDecider{f}
	if decider != nil {
		d = decider(f)
	}
	api, err := service.NewAPI(service.APIOptions{Store: st, Accounts: m, Audit: log, Settings: f.settings,
		Decider: d, NodeID: "node-1", Now: func() time.Time { return f.now },
		Logger: slog.New(slog.NewTextHandler(&f.logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = api.Close(context.Background()) })
	f.api, f.ops = api, New(api)
	if _, err := m.CreateUser(f.ctx, operator(), auth.NewUser{Name: "carol", Role: auth.Admin,
		Password: "correct horse battery staple"}); err != nil {
		t.Fatal(err)
	}
	f.reader = f.caller(m, auth.PackagesRead)
	f.nobody = f.caller(m, auth.SettingsRead)
	return f
}

func operator() auth.Actor {
	return auth.LocalActor("root").From(auth.Origin{Notes: []auth.Note{{Name: "uid", Value: "0"},
		{Name: "pid", Value: "1"}}})
}

var tokens int

func (f *fixture) caller(m *auth.Manager, scopes ...auth.Scope) service.APICaller {
	f.t.Helper()
	tokens++
	tk, err := m.CreateToken(f.ctx, operator(), auth.TokenRequest{Kind: auth.APIToken,
		Name: "t" + string(rune('a'+tokens%26)) + strings.Repeat("x", tokens/26), Machine: true, Scopes: scopes,
		Port: auth.AdminPort})
	if err != nil {
		f.t.Fatal(err)
	}
	who, err := f.api.Authenticate(f.ctx, service.Credentials{Port: service.AdminAPIPort,
		Authorization: []string{"Bearer " + tk.Secret.Reveal()}})
	if err != nil {
		f.t.Fatal(err)
	}
	return who
}

// set changes the settings in force, as a reload does.
func (f *fixture) set(change func(*config.Settings)) {
	f.t.Helper()
	s := *f.settings
	change(&s)
	commit, err := f.api.PrepareReload(&s)
	if err != nil {
		f.t.Fatal(err)
	}
	commit()
	f.settings = &s
}

func (f *fixture) write(fn func(a *store.Agreed) error) {
	f.t.Helper()
	if err := f.st.WriteAgreed(f.ctx, fn); err != nil {
		f.t.Fatal(err)
	}
}

// published stores the publish time of a version, or of one file of it.
func (f *fixture) published(typ, pkg, version, file string, at time.Time) {
	f.t.Helper()
	f.write(func(a *store.Agreed) error {
		return a.PutPublishTime(f.ctx, store.PublishTime{PublishKey: store.PublishKey{Type: typ, Package: pkg,
			Version: version, File: file}, Published: at, FirstSeen: at.Add(time.Minute)})
	})
}

// record stores a hash record whose sha256 is the byte b, 32 times.
func (f *fixture) record(typ, pkg, version, file string, b byte) {
	f.t.Helper()
	r := store.HashRecord{HashKey: store.HashKey{Type: typ, Package: pkg, Version: version, File: file}, Size: 10,
		TypeHashAlg: "sha512", TypeHash: "abc", FirstSeen: start, Source: store.FromUpstream}
	for i := range r.SHA256 {
		r.SHA256[i] = b
	}
	f.write(func(a *store.Agreed) error { return a.PutHashRecord(f.ctx, r) })
}

func (f *fixture) sight(typ, pkg, version string) {
	f.t.Helper()
	f.write(func(a *store.Agreed) error {
		return a.PutVersionSight(f.ctx, store.VersionSight{Type: typ, Package: pkg, Version: version,
			FirstSeen: start.Add(time.Hour)})
	})
}

func (f *fixture) query(raw string, params []string) service.Query {
	f.t.Helper()
	q, err := service.ParseQuery(raw, params...)
	if err != nil {
		f.t.Fatal(err)
	}
	return q
}

func code(err error) string {
	if err == nil {
		return ""
	}
	return service.AsProblem(err).Code
}

var errDisk = errors.New("disk")

func day(n int) time.Time { return start.Add(-time.Duration(n) * 24 * time.Hour) }

type (
	settingsAlias = config.Settings
	mirrorAlias   = config.Mirror
)
