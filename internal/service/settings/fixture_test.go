// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package settings

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/service/mirrors"
	"github.com/tobias-nawa/mirror/internal/store"
)

const testFile = `version = 1

[policy]
cooldown = "7d"

[types.npm]
private_namespaces = ["@file/*"]

[mirrors.npm-main]
type = "npm"
upstream = "https://registry.npmjs.org/"

[mirrors.npm-main.policy]
serve_private_namespaces = ["@file/*"]
serve_private_namespaces_reason = "the internal packages"
serve_private_namespaces_owner = "alice"

[mirrors.pypi-main]
type = "pypi"
upstream = "https://pypi.org/simple/"

[[pins]]
mirror = "pypi-main"
package = "requests"
`

var now = time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)

// applier puts a change in force as cmd/mirror does, on file: err fails it before the change.
type applier struct {
	mu   sync.Mutex
	api  *service.API
	file string
	err  error
}

func (a *applier) Apply(ctx context.Context, stored func(context.Context) (config.Stored, error),
	write func(old, next *config.Settings) error) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.err != nil {
		return a.err
	}
	st, err := stored(ctx)
	if err != nil {
		return err
	}
	next, err := config.LoadStored("mirror.toml", []byte(a.file), st)
	if err != nil {
		return err
	}
	if next, err = mirrors.Join(a.api.Settings(), next, st.MirrorRows); err != nil {
		return err
	}
	commit, err := a.api.PrepareReload(next)
	if err != nil {
		return &service.Refused{Msg: err.Error()}
	}
	if err := write(a.api.Settings(), next); err != nil {
		return err
	}
	commit()
	return nil
}

func (a *applier) Hold(_ context.Context, fn func(*config.Settings) error) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.err != nil {
		return a.err
	}
	return fn(a.api.Settings())
}

type fixture struct {
	t                        *testing.T
	ctx                      context.Context
	st                       *store.Store
	api                      *service.API
	ops                      *Ops
	ap                       *applier
	alerts                   *alerts.Alerts
	all, policy, cache, read service.APICaller
	mirrors                  service.APICaller
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureWith(t, testFile, &applier{file: testFile})
}

// newFixtureWith starts with the config file text, and ap as the applier; nil passes no applier.
func newFixtureWith(t *testing.T, text string, ap *applier) *fixture {
	t.Helper()
	f := &fixture{t: t, ctx: service.WithClientAddress(context.Background(), netip.MustParseAddr("192.0.2.1")),
		ap: ap}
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
	log, err := audit.New(f.ctx, st, "node-1")
	if err != nil {
		t.Fatal(err)
	}
	m, err := auth.NewManager(st, auth.DefaultSettings(), service.AuthAudit(log))
	if err != nil {
		t.Fatal(err)
	}
	s, err := config.LoadStored("mirror.toml", []byte(text), config.Stored{})
	if err != nil {
		t.Fatal(err)
	}
	al, err := alerts.New(alerts.Options{Store: st, Audit: log, Node: "node-1",
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	f.alerts = al
	opts := service.APIOptions{Store: st, Accounts: m, Audit: log, Settings: s, NodeID: "node-1", Alerts: al,
		MaxEntries: 2, Now: func() time.Time { return now }, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if ap != nil {
		opts.Applier = ap
	}
	f.api, err = service.NewAPI(opts)
	if err != nil {
		t.Fatal(err)
	}
	if ap != nil {
		ap.api = f.api
	}
	t.Cleanup(func() { _ = f.api.Close(context.Background()) })
	f.st, f.ops = st, New(f.api)
	if _, err := m.CreateUser(f.ctx, operator(), auth.NewUser{Name: "alice", Role: auth.Admin,
		Password: "correct horse battery staple"}); err != nil {
		t.Fatal(err)
	}
	f.all = f.token(m, "all", auth.PolicyWrite, auth.CacheWrite, auth.MirrorsWrite, auth.SettingsRead)
	f.policy = f.token(m, "policy", auth.PolicyWrite)
	f.cache = f.token(m, "cache", auth.CacheWrite)
	f.mirrors = f.token(m, "mirrors", auth.MirrorsWrite)
	f.read = f.token(m, "read", auth.SettingsRead)
	return f
}

func operator() auth.Actor {
	return auth.LocalActor("root").From(auth.Origin{Notes: []auth.Note{{Name: "uid", Value: "0"},
		{Name: "pid", Value: "1"}}})
}

func (f *fixture) token(m *auth.Manager, name string, scopes ...auth.Scope) service.APICaller {
	f.t.Helper()
	tk, err := m.CreateToken(f.ctx, operator(), auth.TokenRequest{Kind: auth.APIToken, Name: name, Machine: true,
		Scopes: scopes, Port: auth.AdminPort})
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

func code(err error) string {
	if err == nil {
		return ""
	}
	return service.AsProblem(err).Code
}

// etag returns the ETag of the settings in force.
func (f *fixture) etag() string { return viewOf(f.api.Settings()).ETag }

// patch sends body as who with the ETag of the settings in force.
func (f *fixture) patch(who service.APICaller, body string) (View, error) {
	return f.ops.Update(f.ctx, who, []string{f.etag()}, func() ([]byte, error) { return []byte(body), nil })
}

// lastAudit returns the newest audit log entry.
func (f *fixture) lastAudit() store.AuditEntry {
	f.t.Helper()
	rows, err := f.st.AuditEntries(f.ctx, store.AuditFilter{}, store.AuditPage{Limit: 1})
	if err != nil || len(rows) == 0 {
		f.t.Fatalf("no audit entry: %v", err)
	}
	return rows[0]
}

func nsBody(typ, ns string) func(*NamespaceRequest) error {
	return func(r *NamespaceRequest) error { *r = NamespaceRequest{Type: typ, Namespace: ns}; return nil }
}
