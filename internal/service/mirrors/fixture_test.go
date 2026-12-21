// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package mirrors

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/certs"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

// fileText is the config file of a fixture: the mirror npm-main, a cooldown of the npm type, and a global reason.
const fileText = `version = 1

[policy]
cooldown = "3d"

[types.npm.policy]
cooldown = "5d"

[mirrors.npm-main]
type = "npm"
upstream = "https://registry.npmjs.org/"

[mirrors.npm-main.policy]
install_scripts = "block"
`

// fixture is a node with the mirror npm-main of the file, a token with every scope of mirrors (admin), one that
// may only read (reader), and one with mirrors.write alone (writer).
type fixture struct {
	t        testing.TB
	ctx      context.Context
	st       *store.Store
	api      *service.API
	log      *audit.Log
	ops      *Ops
	logs     bytes.Buffer
	settings *config.Settings
	// upstream is the answer of the test request; checked counts the requests.
	upstream error
	checked  int
	// fetches are the fetches of this node from each upstream.
	fetches map[string]service.UpstreamFetch

	admin, reader, writer service.APICaller
	// policy has policy.write and no mirrors.write, as a security admin.
	policy service.APICaller
}

var start = time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)

func newFixture(t testing.TB) *fixture {
	t.Helper()
	f := &fixture{t: t, fetches: map[string]service.UpstreamFetch{}}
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
	if f.settings, err = config.Load("mirror.toml", []byte(fileText)); err != nil {
		t.Fatal(err)
	}
	ca, err := certs.LoadOrCreate(filepath.Join(dir, "ca"), []string{"localhost"}, certs.Options{})
	if err != nil {
		t.Fatal(err)
	}
	api, err := service.NewAPI(service.APIOptions{Store: st, Accounts: m, Audit: log, Settings: f.settings,
		NodeID: "node-1", Now: func() time.Time { return start }, CACertificate: ca.CertificatePEM(),
		Logger:        slog.New(slog.NewTextHandler(&f.logs, nil)),
		CheckUpstream: func(context.Context, string, *config.Mirror) error { f.checked++; return f.upstream },
		UpstreamHealth: func(name string) (service.UpstreamFetch, bool) {
			fetch, sent := f.fetches[name]
			return fetch, sent
		}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = api.Close(context.Background()) })
	f.api, f.ops, f.log = api, New(api), log
	if _, err := m.CreateUser(f.ctx, operator(), auth.NewUser{Name: "carol", Role: auth.Admin,
		Password: "correct horse battery staple"}); err != nil {
		t.Fatal(err)
	}
	f.admin = f.caller(m, "admin", auth.MirrorsWrite, auth.PolicyWrite, auth.CacheWrite, auth.SettingsRead,
		auth.PackagesRead)
	f.reader = f.caller(m, "reader", auth.SettingsRead, auth.PackagesRead)
	f.writer = f.caller(m, "writer", auth.MirrorsWrite)
	f.policy = f.caller(m, "policy", auth.PolicyWrite, auth.SettingsRead, auth.PackagesRead)
	return f
}

func (f *fixture) caller(m *auth.Manager, name string, scopes ...auth.Scope) service.APICaller {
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

func operator() auth.Actor {
	return auth.LocalActor("root").From(auth.Origin{Notes: []auth.Note{{Name: "uid", Value: "0"},
		{Name: "pid", Value: "1"}}})
}

// set changes the settings in force, as a reload does.
func (f *fixture) set(change func(*config.Settings)) {
	f.t.Helper()
	s := *f.api.Settings()
	change(&s)
	commit, err := f.api.PrepareReload(&s)
	if err != nil {
		f.t.Fatal(err)
	}
	commit()
}

func body[T any](v T) func(*T) error {
	return func(dst *T) error { *dst = v; return nil }
}

var errBody = errors.New("the body")

func badBody[T any](*T) error { return errBody }

// npm is the request of a new npm mirror name.
func npm(name string, extra Keys) CreateRequest {
	k := Keys{"type": "npm", "upstream": "https://registry.npmjs.org/"}
	for key, v := range extra {
		k[key] = v
	}
	return CreateRequest{Name: name, Keys: k}
}

// create adds the mirror of req as admin and fails the test on an error.
func (f *fixture) create(req CreateRequest) ConfigView {
	f.t.Helper()
	v, err := f.ops.Create(f.ctx, f.admin, body(req))
	if err != nil {
		f.t.Fatalf("create %s: %v", req.Name, err)
	}
	return v
}

// lastAudit returns the newest audit log entries of kind, newest first.
func (f *fixture) audit(kind audit.Kind) []store.AuditEntry {
	f.t.Helper()
	rows, err := f.st.AuditEntries(f.ctx, store.AuditFilter{}, store.AuditPage{Limit: 100})
	if err != nil {
		f.t.Fatal(err)
	}
	var out []store.AuditEntry
	for _, r := range rows {
		if r.Kind == string(kind) {
			out = append(out, r)
		}
	}
	return out
}

// code returns the problem code of err, or "" for an error that is no problem.
func code(err error) string {
	var p *service.Problem
	if errors.As(err, &p) {
		return p.Code
	}
	return ""
}

// pointer returns the pointer of the first field error of err.
func pointer(err error) string {
	var p *service.Problem
	if errors.As(err, &p) && len(p.Errors) > 0 {
		return p.Errors[0].Pointer
	}
	return ""
}
