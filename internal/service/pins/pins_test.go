// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package pins

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

const pinsFile = `version = 1

[mirrors.npm-main]
type = "npm"
upstream = "https://registry.npmjs.org/"

[mirrors.npm-off]
type = "npm"
upstream = "https://registry.npmjs.org/"

[mirrors.npm-off.cache]
mode = "off"

[[pins]]
mirror = "npm-main"
package = "left-pad"
version = "1.3.0"
`

var now = time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)

type fixture struct {
	t           *testing.T
	ctx         context.Context
	st          *store.Store
	api         *service.API
	ops         *Ops
	settings    *config.Settings
	admin, read service.APICaller
	hold        *holder
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, ctx: service.WithClientAddress(context.Background(), netip.MustParseAddr("192.0.2.1"))}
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
	if f.settings, err = config.Load("mirror.toml", []byte(pinsFile)); err != nil {
		t.Fatal(err)
	}
	f.hold = &holder{}
	f.api, err = service.NewAPI(service.APIOptions{Store: st, Accounts: m, Audit: log, Settings: f.settings,
		NodeID: "node-1", MaxEntries: 2, Now: func() time.Time { return now }, Applier: f.hold,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.api.Close(context.Background()) })
	f.st, f.ops, f.hold.api = st, New(f.api), f.api
	if _, err := m.CreateUser(f.ctx, operator(), auth.NewUser{Name: "alice", Role: auth.Admin,
		Password: "correct horse battery staple"}); err != nil {
		t.Fatal(err)
	}
	f.admin = f.token(m, "admin", auth.CacheWrite)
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

func body(r Request) func(*Request) error { return func(dst *Request) error { *dst = r; return nil } }

func code(err error) string {
	if err == nil {
		return ""
	}
	return service.AsProblem(err).Code
}

func (f *fixture) create(r Request) (View, error) { return f.ops.Create(f.ctx, f.admin, body(r)) }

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

// TestPinNoAdapter: a pin on a package type that no adapter serves is refused. The type is no package type at
// all, so the test holds whichever types get an adapter.
func TestPinNoAdapter(t *testing.T) {
	if _, _, err := keyOf("no-such-type", "m", "a", ""); code(err) != service.ProblemInvalidRequest {
		t.Errorf("no adapter: %v", err)
	}
}

func TestPinLifecycle(t *testing.T) {
	f := newFixture(t)
	v, err := f.create(Request{Mirror: "npm-main", Package: "express", Version: "4.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	if v.ID != "1" || v.Package != "express" || v.Source != SourceDatabase || v.PinnedBy == "" || v.ETag == "" {
		t.Errorf("created %+v", v)
	}
	f.wantAudit(audit.CachePin, "express")
	if got, err := f.ops.Get(f.ctx, f.read, "1"); err != nil || got != v {
		t.Errorf("get %+v, %v", got, err)
	}
	f.checkList(v)
	if err := f.ops.Delete(f.ctx, f.admin, "1", []string{`"stale"`}); code(err) != service.ProblemPreconditionFailed {
		t.Errorf("stale: %v", err)
	}
	if err := f.ops.Delete(f.ctx, f.admin, "1", []string{v.ETag}); err != nil {
		t.Fatal(err)
	}
	f.wantAudit(audit.CacheUnpin, "express")
	if _, err := f.ops.Get(f.ctx, f.read, "1"); code(err) != service.ProblemNotFound {
		t.Errorf("a removed pin: %v", err)
	}
}

// wantAudit checks the kind and the package of the newest audit log entry.
func (f *fixture) wantAudit(kind audit.Kind, pkg string) {
	f.t.Helper()
	e, err := f.st.AuditEntries(f.ctx, store.AuditFilter{}, store.AuditPage{Limit: 1})
	if err != nil || len(e) != 1 || e[0].Kind != string(kind) || e[0].Package != pkg {
		f.t.Errorf("audit %+v, %v", e, err)
	}
}

// checkList lists the pins: v of the database, then the pin of the file.
func (f *fixture) checkList(v View) {
	f.t.Helper()
	page, err := f.ops.List(f.ctx, f.read, service.Query{})
	if err != nil || len(page.Items) != 2 || page.Items[0] != v || page.Items[1].Source != SourceFile {
		f.t.Fatalf("list %+v, %v", page, err)
	}
	file := page.Items[1]
	if file.Package != "left-pad" || !strings.HasPrefix(file.ID, "f") || file.PinnedBy != "" {
		f.t.Errorf("file pin %+v", file)
	}
	if got, err := f.ops.Get(f.ctx, f.read, file.ID); err != nil || got != file {
		f.t.Errorf("get of the file pin %+v, %v", got, err)
	}
}

func TestPinFilters(t *testing.T) {
	f := newFixture(t)
	for _, p := range []string{"a", "b"} {
		if _, err := f.create(Request{Mirror: "npm-main", Package: p}); err != nil {
			t.Fatal(err)
		}
	}
	q, err := service.ParseQuery("mirror=npm-main&prefix=b&limit=1", ListParams...)
	if err != nil {
		t.Fatal(err)
	}
	page, err := f.ops.List(f.ctx, f.read, q)
	if err != nil || len(page.Items) != 1 || page.Items[0].Package != "b" {
		t.Errorf("filtered %+v, %v", page, err)
	}
	for _, raw := range []string{"mirror=-x", "prefix=" + strings.Repeat("a", 2000), "limit=0"} {
		q, err := service.ParseQuery(raw, ListParams...)
		if err == nil {
			_, err = f.ops.List(f.ctx, f.read, q)
		}
		if code(err) != service.ProblemInvalidRequest {
			t.Errorf("%s: %v", raw, err)
		}
	}
}

func TestPinRefused(t *testing.T) {
	f := newFixture(t)
	first, err := f.create(Request{Mirror: "npm-main", Package: "a"})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		req  Request
		want string
	}{
		{"no package", Request{Mirror: "npm-main"}, service.ProblemInvalidRequest},
		{"no mirror", Request{Package: "a"}, service.ProblemInvalidRequest},
		{"unknown mirror", Request{Mirror: "nope", Package: "a"}, service.ProblemNotFound},
		{"mode off", Request{Mirror: "npm-off", Package: "a"}, service.ProblemPinned},
		{"prefix", Request{Mirror: "npm-main", Package: "a*"}, service.ProblemInvalidRequest},
		{"bad name", Request{Mirror: "npm-main", Package: "a b"}, service.ProblemInvalidRequest},
		{"bad version", Request{Mirror: "npm-main", Package: "a", Version: "x y"}, service.ProblemInvalidRequest},
		{"control character", Request{Mirror: "npm-main", Package: "a\x00"}, service.ProblemInvalidRequest},
		{"in the file", Request{Mirror: "npm-main", Package: "left-pad", Version: "1.3.0"}, service.ProblemSetInFile},
		{"twice", Request{Mirror: "npm-main", Package: "a"}, service.ProblemAlreadyExists},
	} {
		if _, err := f.create(c.req); code(err) != c.want {
			t.Errorf("%s: %v, want %s", c.name, err, c.want)
		}
	}
	if _, err := f.create(Request{Mirror: "npm-main", Package: "b"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.create(Request{Mirror: "npm-main", Package: "c"}); code(err) != service.ProblemTooManyEntries {
		t.Errorf("a third pin: %v", err)
	}
	if _, err := f.ops.Create(f.ctx, f.read, body(Request{})); code(err) != service.ProblemForbidden {
		t.Errorf("without cache.write: %v", err)
	}
	errBody := errors.New("body")
	if _, err := f.ops.Create(f.ctx, f.admin, func(*Request) error { return errBody }); !errors.Is(err, errBody) {
		t.Errorf("a bad body: %v", err)
	}
	for _, c := range []struct {
		id, ifMatch, want string
	}{
		{"1", "", service.ProblemPreconditionRequired},
		{"%", first.ETag, service.ProblemInvalidRequest},
		{"0", first.ETag, service.ProblemNotFound},
		{"99", first.ETag, service.ProblemNotFound},
		{"fnope", first.ETag, service.ProblemNotFound},
		{fileID(f), first.ETag, service.ProblemSetInFile},
	} {
		var values []string
		if c.ifMatch != "" {
			values = []string{c.ifMatch}
		}
		if err := f.ops.Delete(f.ctx, f.admin, c.id, values); code(err) != c.want {
			t.Errorf("delete %s: %v, want %s", c.id, err, c.want)
		}
	}
	if err := f.ops.Delete(f.ctx, f.read, "1", []string{first.ETag}); code(err) != service.ProblemForbidden {
		t.Errorf("delete without cache.write: %v", err)
	}
	if _, err := f.ops.Get(f.ctx, f.admin, "%"); code(err) != service.ProblemInvalidRequest {
		t.Errorf("get of a bad id: %v", err)
	}
	if _, err := f.ops.Get(f.ctx, f.admin, "fnope"); code(err) != service.ProblemNotFound {
		t.Errorf("get of an unknown file id: %v", err)
	}
}

func fileID(f *fixture) string { return fromFile(f.settings)[0].view.ID }

func TestPinsIgnored(t *testing.T) {
	f := newFixture(t)
	v, err := f.create(Request{Mirror: "npm-main", Package: "a"})
	if err != nil {
		t.Fatal(err)
	}
	f.set(func(s *config.Settings) { s.Database.IgnoreSettings = true })
	if _, err := f.create(Request{Mirror: "npm-main", Package: "b"}); code(err) != service.ProblemSettingsIgnored {
		t.Errorf("create: %v", err)
	}
	if err := f.ops.Delete(f.ctx, f.admin, "1", []string{v.ETag}); code(err) != service.ProblemSettingsIgnored {
		t.Errorf("delete: %v", err)
	}
}

// TestPinOnModeOffInForce: the mode is read under the lock of the reloads from the settings in force, at the
// global level and at the mirror, so a change that turned the cache off after the first check refuses the pin.
func TestPinOnModeOffInForce(t *testing.T) {
	for _, extra := range []string{"\n[cache]\nmode = \"off\"\n", "\n[mirrors.npm-main.cache]\nmode = \"off\"\n"} {
		f := newFixture(t)
		s, err := config.Load("mirror.toml", []byte("version = 1\n[mirrors.npm-main]\ntype = \"npm\"\n"+
			"upstream = \"https://registry.npmjs.org/\"\n"+extra))
		if err != nil {
			t.Fatal(err)
		}
		f.hold.s = s
		if _, err := f.create(Request{Mirror: "npm-main", Package: "a"}); code(err) != service.ProblemPinned {
			t.Errorf("%q: create: %v", extra, err)
		}
		f.hold.s = nil
		if _, err := f.create(Request{Mirror: "npm-main", Package: "a"}); err != nil {
			t.Errorf("create: %v", err)
		}
		pypi, err := config.Load("mirror.toml", []byte("version = 1\n[mirrors.npm-main]\ntype = \"pypi\"\n"+
			"upstream = \"https://pypi.org/simple/\"\n"))
		if err != nil {
			t.Fatal(err)
		}
		f.hold.s = pypi
		if _, err := f.create(Request{Mirror: "npm-main", Package: "b"}); code(err) != service.ProblemNotFound {
			t.Errorf("a mirror of another type in force: %v", err)
		}
	}
}

// holder runs Hold with the settings s, or the settings of the API while s is nil.
type holder struct {
	api *service.API
	s   *config.Settings
}

func (h *holder) Apply(context.Context, func(context.Context) (config.Stored, error),
	func(old, next *config.Settings) error) error {
	return errors.New("no change of the settings in this test")
}

func (h *holder) Hold(_ context.Context, fn func(*config.Settings) error) error {
	if h.s != nil {
		return fn(h.s)
	}
	return fn(h.api.Settings())
}

func TestPinsReadFails(t *testing.T) {
	f := newFixture(t)
	v, err := f.create(Request{Mirror: "npm-main", Package: "a"})
	if err != nil {
		t.Fatal(err)
	}
	_ = f.st.Close()
	if _, err := f.ops.List(f.ctx, f.read, service.Query{}); code(err) != service.ProblemInternal {
		t.Errorf("list: %v", err)
	}
	if _, err := f.ops.Get(f.ctx, f.read, "1"); code(err) != service.ProblemInternal {
		t.Errorf("get: %v", err)
	}
	if _, err := f.create(Request{Mirror: "npm-main", Package: "b"}); code(err) != service.ProblemInternal {
		t.Errorf("create: %v", err)
	}
	if err := f.ops.Delete(f.ctx, f.admin, "1", []string{v.ETag}); code(err) != service.ProblemInternal {
		t.Errorf("delete: %v", err)
	}
	if _, err := f.ops.List(f.ctx, service.APICaller{}, service.Query{}); code(err) != service.ProblemForbidden {
		t.Errorf("list without a caller: %v", err)
	}
	if _, err := f.ops.Get(f.ctx, service.APICaller{}, "1"); code(err) != service.ProblemForbidden {
		t.Errorf("get without a caller: %v", err)
	}
}

func TestPath(t *testing.T) {
	if Path("3") != "/api/v1/pins/3" {
		t.Error(Path("3"))
	}
}
