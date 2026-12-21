// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/repoapi"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

// e2eNow is the clock of the core in these tests. old is past the default cooldown of 3 days, young inside it.
var (
	e2eNow = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	old    = e2eNow.Add(-30 * 24 * time.Hour)
	young  = e2eNow.Add(-24 * time.Hour)
)

// release is one version a world publishes, with the bytes of its file.
type release struct {
	version   string
	published time.Time
	content   []byte
	external  bool
}

// world is the upstream of one package type: it writes the documents a registry of that type serves.
type world interface {
	// adapter returns the adapter of the package type.
	adapter(u *fakeUpstream) ecosystem.Adapter
	// publish writes the documents of pkg with its releases, and the files under the paths source returns.
	publish(u *fakeUpstream, pkg string, rs []release)
	// pkg and version map a short name and a version like "1.0.0" to the form of the type.
	pkg(short string) string
	version(v string) string
	// content returns valid bytes of the file of pkg and version; seed makes them differ.
	content(pkg, version, seed string) []byte
	// meta and file are the paths of the version list and the file on the repository port, below the mirror.
	meta(pkg string) string
	file(pkg, version string) string
	// source is the upstream path of the file.
	source(pkg, version string) string
}

// upAnswer is one document of the fake upstream.
type upAnswer struct {
	body    []byte
	modTime time.Time
}

// fakeUpstream serves the documents a world wrote and counts the requests: a GET by its path, any other method as
// "<method> <path>". While hold is set, a GET of the path held waits for hold to close.
type fakeUpstream struct {
	*httptest.Server
	mu   sync.Mutex
	docs map[string]upAnswer
	hits map[string]int
	hold chan struct{}
	held string
}

func newFakeUpstream(t *testing.T) *fakeUpstream {
	u := &fakeUpstream{docs: map[string]upAnswer{}, hits: map[string]int{}}
	u.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		key := r.URL.Path
		if r.Method != http.MethodGet {
			key = r.Method + " " + key
		}
		u.hits[key]++
		d, ok := u.docs[r.URL.Path]
		hold := u.hold
		if key != u.held {
			hold = nil
		}
		u.mu.Unlock()
		if hold != nil {
			<-hold
		}
		if !ok {
			http.NotFound(w, r)
			return
		}
		if !d.modTime.IsZero() {
			w.Header().Set("Last-Modified", d.modTime.UTC().Format(http.TimeFormat))
		}
		_, _ = w.Write(d.body)
	}))
	t.Cleanup(u.Close)
	return u
}

// anyHost returns a client that sends a request for any host to the fake upstream, as if it were every upstream and
// file host a test names.
func (u *fakeUpstream) anyHost() service.Doer {
	c, host := u.Client(), strings.TrimPrefix(u.URL, "http://")
	return doerFunc(func(r *http.Request) (*http.Response, error) {
		r.URL.Scheme, r.URL.Host = "http", host
		return c.Do(r)
	})
}

// doerFunc is a service.Doer of a function.
type doerFunc func(*http.Request) (*http.Response, error)

func (f doerFunc) Do(r *http.Request) (*http.Response, error) { return f(r) }

func (u *fakeUpstream) set(path string, body []byte, modTime time.Time) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.docs[path] = upAnswer{body: body, modTime: modTime}
}

func (u *fakeUpstream) count(path string) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.hits[path]
}

func (u *fakeUpstream) total() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	n := 0
	for _, c := range u.hits {
		n += c
	}
	return n
}

// e2e is a core with a real adapter, a database in a private folder, and the repository port in front.
type e2e struct {
	t       *testing.T
	typ     string
	w       world
	up      *fakeUpstream
	port    *httptest.Server
	st      *store.Store
	blobDir string
	token   string
	// The parts an API on the same node needs.
	core     *service.Core
	accounts *auth.Manager
	log      *audit.Log
	settings *config.Settings
}

// e2eFeed lists no version, read an hour ago.
type e2eFeed struct{}

func (e2eFeed) Lookup(context.Context, string, string, string) (policy.Feed, error) {
	return policy.Feed{Status: policy.FeedNotListed, ReadAt: e2eNow.Add(-time.Hour)}, nil
}

func newE2E(t *testing.T, typ string, w world, configure func(*config.Settings)) *e2e {
	t.Helper()
	e := &e2e{t: t, typ: typ, w: w, up: newFakeUpstream(t)}
	// The core needs the URL of the port, so the handler comes after the server started.
	h := &lateHandler{}
	e.port = httptest.NewServer(h)
	t.Cleanup(e.port.Close)
	s := config.Defaults()
	s.Repository.PublicURL = e.port.URL
	upstream := e.up.URL + "/"
	if typ == "pypi" {
		// The upstream of a PyPI mirror is the simple root, the URL pip takes as --index-url.
		upstream += "simple/"
	}
	mc := &config.Mirror{Type: typ, Upstream: upstream, UpstreamAuth: "none"}
	if typ == "npm" || typ == "cargo" {
		mc.Policy.ExternalSources = "block"
	}
	s.Mirrors["main"] = mc
	if configure != nil {
		configure(s)
	}
	root := t.TempDir()
	key := filepath.Join(root, "database.key")
	if err := store.CreateKey(key); err != nil {
		t.Fatal(err)
	}
	// store.Open creates the folder of the database with mode 0700.
	st, err := store.Open(filepath.Join(root, "db", "mirror.db"), key, store.Options{Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	e.st = st
	e.blobDir = filepath.Join(root, "storage")
	bs, err := blob.Open(e.blobDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bs.Close() })
	log, err := audit.New(context.Background(), st, "node-1")
	if err != nil {
		t.Fatal(err)
	}
	// A machine pull token for the mirror, created as an operator on the host does it.
	accounts, err := auth.NewManager(st, auth.DefaultSettings(), service.AuthAudit(log))
	if err != nil {
		t.Fatal(err)
	}
	// An operator on the host, as the local socket names one: the account and the process.
	operator := auth.LocalActor("root").From(auth.Origin{Notes: []auth.Note{{Name: "uid", Value: "0"},
		{Name: "pid", Value: "1"}}})
	tk, err := accounts.CreateToken(context.Background(), operator, auth.TokenRequest{
		Kind: auth.PullToken, Name: "ci", Machine: true, Mirrors: []string{"main"}})
	if err != nil {
		t.Fatal(err)
	}
	e.token = tk.Secret.Reveal()
	core, err := service.New(service.Options{Settings: s, Store: st, Blobs: bs, Audit: log,
		Auth: service.NewTokens(accounts),
		Feed: e2eFeed{}, Upstreams: map[string]service.Doer{"main": e.up.anyHost()},
		Now: func() time.Time { return e2eNow }, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	h.set(repoapi.New(core, repoapi.Options{Adapters: []ecosystem.Adapter{w.adapter(e.up)}}))
	e.core, e.accounts, e.log, e.settings = core, accounts, log, s
	return e
}

// lateHandler is the handler of a server that started before the handler existed. A request can come from another
// process, such as a client the test runs, which gives the race detector no order between the write of a plain
// variable and its read; the atomic pointer gives it one.
type lateHandler struct{ h atomic.Pointer[http.Handler] }

func (l *lateHandler) set(h http.Handler) { l.h.Store(&h) }

func (l *lateHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := l.h.Load()
	if h == nil {
		http.Error(w, "the handler is not set yet", http.StatusServiceUnavailable)
		return
	}
	(*h).ServeHTTP(w, r)
}

// get sends a GET for path below the mirror, with the token as the password of Basic authentication.
func (e *e2e) get(path string) (int, string) {
	e.t.Helper()
	req, err := http.NewRequest(http.MethodGet, e.port.URL+"/"+e.typ+"/main/"+path, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	req.SetBasicAuth("ci", e.token)
	resp, err := e.port.Client().Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		e.t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}

// want checks the status, and that the body holds text.
func (e *e2e) want(path string, status int, text string) string {
	e.t.Helper()
	got, body := e.get(path)
	if got != status || !strings.Contains(body, text) {
		e.t.Fatalf("GET %s = %d %q, want %d with %q", path, got, body, status, text)
	}
	return body
}

// auditHas reports whether the audit log has an entry of kind with code for pkg.
func (e *e2e) auditHas(kind audit.Kind, code, pkg string) bool {
	e.t.Helper()
	list, err := e.st.AuditEntries(context.Background(), store.AuditFilter{},
		store.AuditPage{Oldest: true, Limit: store.MaxAuditPage})
	if err != nil {
		e.t.Fatal(err)
	}
	for _, x := range list {
		if x.Kind == string(kind) && x.Code == code && x.Package == pkg {
			return true
		}
	}
	return false
}

// removeBlobs deletes every stored blob from the disk (blob.Open documents the layout).
func (e *e2e) removeBlobs() {
	e.t.Helper()
	n := 0
	err := filepath.WalkDir(filepath.Join(e.blobDir, "blobs", "sha256"), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		n++
		return os.Remove(p)
	})
	if err != nil || n == 0 {
		e.t.Fatalf("removed %d blobs: %v", n, err)
	}
}

// runScenarios runs the requests every package type must answer the same way.
func runScenarios(t *testing.T, typ string, w world, private string) {
	t.Run("young hidden, old served", func(t *testing.T) { scenarioCooldown(t, newE2E(t, typ, w, nil)) })
	t.Run("changed upstream hash", func(t *testing.T) { scenarioChangedHash(t, newE2E(t, typ, w, nil)) })
	t.Run("publish time pinned", func(t *testing.T) { scenarioPinned(t, newE2E(t, typ, w, nil)) })
	t.Run("concurrent requests fetch once", func(t *testing.T) { scenarioConcurrent(t, newE2E(t, typ, w, nil)) })
	t.Run("only a listed version is seen", func(t *testing.T) { scenarioSight(t, newE2E(t, typ, w, nil)) })
	t.Run("private namespace", func(t *testing.T) {
		e := newE2E(t, typ, w, func(s *config.Settings) {
			s.Types[typ] = &config.TypeSettings{PrivateNamespaces: []string{private}}
		})
		pkg := w.pkg("corp")
		w.publish(e.up, pkg, []release{{w.version("1.0.0"), old, w.content(pkg, w.version("1.0.0"), "a"), false}})
		e.want(w.meta(pkg), http.StatusForbidden, "private-namespace")
		e.want(w.file(pkg, w.version("1.0.0")), http.StatusForbidden, "private-namespace")
		if n := e.up.total(); n != 0 {
			t.Errorf("the upstream was asked %d times", n)
		}
	})
}

func scenarioCooldown(t *testing.T, e *e2e) {
	w := e.w
	pkg, v1, v2 := w.pkg("demo"), w.version("1.0.0"), w.version("1.1.0")
	c1 := w.content(pkg, v1, "a")
	w.publish(e.up, pkg, []release{{v1, old, c1, false}, {v2, young, w.content(pkg, v2, "b"), false}})
	body := e.want(w.meta(pkg), http.StatusOK, v1)
	if strings.Contains(body, v2) {
		t.Errorf("the list shows the young version %s: %s", v2, body)
	}
	if got := e.want(w.file(pkg, v1), http.StatusOK, ""); got != string(c1) {
		t.Errorf("file body differs from the upstream file")
	}
	e.want(w.file(pkg, v2), http.StatusForbidden, "cooldown-active")
	if e.up.count(w.source(pkg, v2)) != 0 {
		t.Error("the young file was fetched")
	}
	// A blob deleted from the disk is fetched again and checked against the hash record.
	e.removeBlobs()
	if got := e.want(w.file(pkg, v1), http.StatusOK, ""); got != string(c1) {
		t.Errorf("file body differs after the second fetch")
	}
	if n := e.up.count(w.source(pkg, v1)); n != 2 {
		t.Errorf("the file was fetched %d times, want 2", n)
	}
	if !e.auditHas(audit.PackageServe, "ok", pkg) || !e.auditHas(audit.PackageBlock, "cooldown-active", pkg) {
		t.Error("the audit log misses the serve or the block")
	}
}

func scenarioChangedHash(t *testing.T, e *e2e) {
	w := e.w
	pkg, v := w.pkg("demo"), w.version("1.0.0")
	w.publish(e.up, pkg, []release{{v, old, w.content(pkg, v, "a"), false}})
	e.want(w.file(pkg, v), http.StatusOK, "")
	w.publish(e.up, pkg, []release{{v, old, w.content(pkg, v, "evil"), false}})
	e.want(w.file(pkg, v), http.StatusForbidden, "hash-mismatch")
	if !e.auditHas(audit.PackageBlock, "hash-mismatch", pkg) {
		t.Error("the audit log has no block hash-mismatch")
	}
}

func scenarioPinned(t *testing.T, e *e2e) {
	w := e.w
	pkg, v := w.pkg("demo"), w.version("1.0.0")
	c := w.content(pkg, v, "a")
	w.publish(e.up, pkg, []release{{v, young, c, false}})
	e.want(w.file(pkg, v), http.StatusForbidden, "cooldown-active")
	w.publish(e.up, pkg, []release{{v, old, c, false}})
	e.want(w.file(pkg, v), http.StatusForbidden, "cooldown-active")
	e.want(w.meta(pkg), http.StatusForbidden, "cooldown-active")
	if !e.auditHas(audit.PublishTimeChange, "publish-time-changed", pkg) {
		t.Error("the audit log has no publish time change")
	}
}

func scenarioConcurrent(t *testing.T, e *e2e) {
	w := e.w
	pkg, v := w.pkg("demo"), w.version("1.0.0")
	c := w.content(pkg, v, "a")
	w.publish(e.up, pkg, []release{{v, old, c, false}})
	src := w.source(pkg, v)
	e.up.mu.Lock()
	e.up.hold, e.up.held = make(chan struct{}), src
	e.up.mu.Unlock()
	const n = 4
	var wg sync.WaitGroup
	bodies := make([]string, n)
	for i := range n {
		wg.Go(func() { _, bodies[i] = e.get(w.file(pkg, v)) })
	}
	for i := 0; e.up.count(src) == 0; i++ {
		if i == 1000 {
			close(e.up.hold)
			wg.Wait()
			t.Fatalf("no request reached the file: %q", bodies)
		}
		time.Sleep(5 * time.Millisecond)
	}
	// The others read the metadata and join the download; give them time to arrive.
	time.Sleep(300 * time.Millisecond)
	close(e.up.hold)
	wg.Wait()
	for i, b := range bodies {
		if b != string(c) {
			t.Errorf("request %d got %d bytes, want the file", i, len(b))
		}
	}
	if got := e.up.count(src); got != 1 {
		t.Errorf("the file was fetched %d times, want 1", got)
	}
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func sha512Sum(b []byte) []byte {
	s := sha512.Sum512(b)
	return s[:]
}
