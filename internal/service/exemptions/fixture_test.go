// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package exemptions

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

// unseen is a version the fake decider has no record of.
const unseen = "9.9.9"

// start is the clock of a fixture when it is made.
var start = time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)

// fakeDecider decides every version by decide; err fails every decision.
type fakeDecider struct {
	f *fixture
}

func (d fakeDecider) StoredDecision(_ context.Context, _, _, _, version string) (policy.Decision, error) {
	if d.f.decideErr != nil {
		return policy.Decision{}, d.f.decideErr
	}
	if version == unseen {
		return policy.Decision{}, service.ErrNotSeen
	}
	if dec, ok := d.f.decisions[version]; ok {
		return dec, nil
	}
	return policy.Decision{Action: policy.ActionBlock, Code: policy.CodeCooldownActive,
		Until: d.f.now.Add(7 * 24 * time.Hour)}, nil
}

// fixture is a node with the mirror npm-main and three users: bob, a developer who asks; alice, a security admin;
// and carol, an admin. Each has a personal token; ci is a machine token that carol created, and cli one that an
// operator created on the command line.
type fixture struct {
	t         testing.TB
	ctx       context.Context
	st        *store.Store
	api       *service.API
	ops       *Ops
	now       time.Time
	logs      bytes.Buffer
	decisions map[string]policy.Decision
	decideErr error
	settings  *config.Settings
	ids       map[string]int64
	m         *auth.Manager
	// alerts is the alert state of the node; nil in a fixture of newPlainFixture.
	alerts *alerts.Alerts

	bob, alice, carol, ci, cli, reader service.APICaller
}

// newFixture returns a fixture with an alert state, as cmd/mirror builds the node.
func newFixture(t testing.TB) *fixture {
	t.Helper()
	return buildFixture(t, true)
}

// newPlainFixture returns a fixture without an alert state, in which an alert is only a log line.
func newPlainFixture(t testing.TB) *fixture {
	t.Helper()
	return buildFixture(t, false)
}

func buildFixture(t testing.TB, withAlerts bool) *fixture {
	t.Helper()
	f := &fixture{t: t, now: start, decisions: map[string]policy.Decision{}, ids: map[string]int64{}}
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
	logger := slog.New(slog.NewTextHandler(&f.logs, nil))
	if withAlerts {
		if f.alerts, err = alerts.New(alerts.Options{Store: st, Audit: log, Node: "node-1", Logger: logger,
			Now: func() time.Time { return f.now }}); err != nil {
			t.Fatal(err)
		}
	}
	api, err := service.NewAPI(service.APIOptions{Store: st, Accounts: m, Audit: log, Settings: f.settings,
		Decider: fakeDecider{f}, NodeID: "node-1", Now: func() time.Time { return f.now }, Logger: logger,
		Alerts: f.alerts})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = api.Close(context.Background()) })
	f.api, f.ops, f.m = api, New(api), m
	f.bob = f.personal(m, "bob", auth.Developer, auth.ExemptionsRequest)
	f.alice = f.personal(m, "alice", auth.SecurityAdmin, auth.ExemptionsApprove, auth.ExemptionsRequest)
	f.carol = f.personal(m, "carol", auth.Admin, auth.ExemptionsApprove, auth.ExemptionsRequest)
	f.ci = f.machine(m, carolActor(f), "ci", auth.ExemptionsRequest)
	f.cli = f.machine(m, operator(), "cli", auth.ExemptionsRequest)
	f.reader = f.machine(m, operator(), "reader", auth.SettingsRead)
	return f
}

func operator() auth.Actor {
	return auth.LocalActor("root").From(auth.Origin{Notes: []auth.Note{{Name: "uid", Value: "0"},
		{Name: "pid", Value: "1"}}})
}

func carolActor(f *fixture) auth.Actor {
	return auth.PersonActor(auth.Person{ID: f.ids["carol"], Name: "carol", Role: auth.Admin}).From(origin)
}

var origin = auth.Origin{Port: auth.AdminPort, Address: netip.MustParseAddr("192.0.2.1")}

// personal makes the user name with role and a personal token with scopes, and returns the caller of the token.
func (f *fixture) personal(m *auth.Manager, name string, role auth.Role, scopes ...auth.Scope) service.APICaller {
	f.t.Helper()
	id, err := m.CreateUser(f.ctx, operator(), auth.NewUser{Name: name, Role: role,
		Password: "correct horse battery staple"})
	if err != nil {
		f.t.Fatal(err)
	}
	f.ids[name] = id
	by := auth.PersonActor(auth.Person{ID: id, Name: name, Role: role}).From(origin)
	return f.caller(m, by, false, name, scopes)
}

func (f *fixture) machine(m *auth.Manager, by auth.Actor, name string, scopes ...auth.Scope) service.APICaller {
	return f.caller(m, by, true, name, scopes)
}

func (f *fixture) caller(m *auth.Manager, by auth.Actor, machine bool, name string,
	scopes []auth.Scope) service.APICaller {
	f.t.Helper()
	tk, err := m.CreateToken(f.ctx, by, auth.TokenRequest{Kind: auth.APIToken, Name: name, Machine: machine,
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

func (f *fixture) allowOwn(on bool) {
	f.set(func(s *config.Settings) { s.Policy.ApproveOwnRequest = &on })
}

func body[T any](v T) func(*T) error {
	return func(dst *T) error { *dst = v; return nil }
}

var errBody = errors.New("the body")

func badBody[T any](*T) error { return errBody }

// ask asks as who for pkg 1.0.0 on npm-main and fails the test on an error.
func (f *fixture) ask(who service.APICaller, pkg, version string) RequestView {
	f.t.Helper()
	v, err := f.ops.Ask(f.ctx, who, body(AskRequest{Mirror: "npm-main", Package: pkg, Version: version,
		Reason: "needs the fix"}))
	if err != nil {
		f.t.Fatal(err)
	}
	return v
}

func (f *fixture) approve(who service.APICaller, r RequestView, expires time.Time) (RequestView, error) {
	return f.ops.Approve(f.ctx, who, r.ID, []string{r.ETag}, body(expires))
}

// code returns the problem code of err, or "" for nil.
func code(err error) string {
	if err == nil {
		return ""
	}
	return service.AsProblem(err).Code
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

func (f *fixture) auditCount() int64 {
	f.t.Helper()
	id, err := f.st.LastAuditID(f.ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	return id
}

// want compares a summary of many fields with the summary it should be.
func (f *fixture) want(name, got, want string) {
	f.t.Helper()
	if got != want {
		f.t.Errorf("%s:\n got %s\nwant %s", name, got, want)
	}
}

func reqLine(v RequestView) string {
	return strings.Join([]string{v.ID, v.Mirror, v.Package, v.Version, v.Requester, v.State, v.BlockCode,
		v.CreatedAt, v.DecidedBy, v.DecidedAt, v.ExemptionID, v.RejectionReason, strconv.FormatBool(v.ETag != "")},
		"|")
}

func exLine(v ExemptionView) string {
	return strings.Join([]string{v.ID, v.Mirror, v.Package, v.Version, v.Owner, v.Reason, v.Expires, v.State,
		v.Source, v.RequestID, strings.SplitN(v.RequestedBy, ":", 2)[0], v.ApprovedBy, v.ApprovedAt,
		strconv.FormatBool(v.ETag != "")}, "|")
}

// auditLine sums up the newest audit log entry, with the kind of its actor.
func (f *fixture) auditLine() string {
	f.t.Helper()
	e := f.lastAudit()
	return strings.Join([]string{e.Kind, e.Mirror, e.Package, e.Version, e.Code, e.Reason, e.Port,
		strings.SplitN(e.Actor, ":", 2)[0], string(e.Details)}, "|")
}

// problemLine sums up the problem of err.
func problemLine(err error) string {
	if err == nil {
		return "no error"
	}
	p := service.AsProblem(err)
	return p.Code + " " + p.Existing
}

// ids lists the ids of a page and whether it has a next one.
func ids[T any](p service.Page[T], err error, id func(T) string) string {
	if err != nil {
		return code(err)
	}
	var out []string
	for _, v := range p.Items {
		out = append(out, id(v))
	}
	if p.Next != "" {
		out = append(out, "next")
	}
	return strings.Join(out, " ")
}

func requestID(v RequestView) string     { return v.ID }
func exemptionID(v ExemptionView) string { return v.ID }

// query parses raw with the parameters of an operation.
func (f *fixture) query(raw string, params []string) service.Query {
	f.t.Helper()
	q, err := service.ParseQuery(raw, params...)
	if err != nil {
		f.t.Fatal(err)
	}
	return q
}
