// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/store"
)

// testNow is the clock of every test, the current time of the examples in docs/concepts/04-policy-model.md.
var testNow = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

const (
	goodToken = "good-token"
	denyToken = "other-token"
	failToken = "broken-token"
)

// fakeAdapter routes three kinds of paths: "meta/<package>" (metadata of one package), "root" (metadata without a
// package), and "file/<package>@<version>/<name>" (a file). Its metadata is a JSON list of ecosystem.Version that it
// fetches from "doc/<package>" of the upstream. Render writes one line per shown version and file.
type fakeAdapter struct {
	typ      string
	rewrites bool
	hosts    map[string][]string
}

// FileHosts returns the file hosts the test declares for an upstream host.
func (a *fakeAdapter) FileHosts(host string) []string { return a.hosts[host] }

func (a *fakeAdapter) Type() string   { return a.typ }
func (a *fakeAdapter) Rewrites() bool { return a.rewrites }

func (a *fakeAdapter) Parse(method, path, accept string) (ecosystem.Request, error) {
	switch {
	case path == "root":
		return ecosystem.Request{Kind: ecosystem.KindMetadata, Path: path, Form: "text/plain"}, nil
	case strings.HasPrefix(path, "meta/"):
		return ecosystem.Request{Kind: ecosystem.KindMetadata, Package: path[len("meta/"):], Path: path,
			Form: accept}, nil
	case strings.HasPrefix(path, "file/"):
		pkg, rest, ok := strings.Cut(path[len("file/"):], "@")
		v, _, ok2 := strings.Cut(rest, "/")
		if ok && ok2 {
			// An Accept of "manifest" asks for the form of an OCI manifest, whose media type is in its bytes.
			form := ""
			if accept == ecosystem.FormManifest {
				form = accept
			}
			return ecosystem.Request{Kind: ecosystem.KindFile, Package: pkg, Version: v, Path: path, Form: form}, nil
		}
	case path == "nokind":
		return ecosystem.Request{Path: path}, nil
	}
	return ecosystem.Request{}, ecosystem.Errorf(ecosystem.CodeNotFound, "unknown path")
}

func (a *fakeAdapter) Metadata(ctx context.Context, f ecosystem.Fetcher,
	req ecosystem.Request) (ecosystem.Metadata, error) {
	if req.Package == "" {
		return ecosystem.Metadata{Raw: []byte("root")}, nil
	}
	rc, err := f.Get(ctx, "doc/"+req.Package, "application/json")
	if err != nil {
		return ecosystem.Metadata{}, err
	}
	defer rc.Close()
	raw, err := ecosystem.ReadAll(rc, 1<<20, "the document")
	if err != nil {
		return ecosystem.Metadata{}, err
	}
	var versions []ecosystem.Version
	if err := json.Unmarshal(raw, &versions); err != nil {
		return ecosystem.Metadata{}, errors.New("fake adapter: not a list of versions")
	}
	if req.Kind == ecosystem.KindFile {
		for _, v := range versions {
			if v.Version == req.Version {
				return ecosystem.Metadata{Raw: raw, Versions: []ecosystem.Version{v}}, nil
			}
		}
		return ecosystem.Metadata{}, ecosystem.Errorf(ecosystem.CodeNotFound, "no such version")
	}
	return ecosystem.Metadata{Raw: raw, Versions: versions}, nil
}

func (a *fakeAdapter) Render(w io.Writer, req ecosystem.Request, md ecosystem.Metadata, hidden map[string]bool,
	base string) error {
	if req.Package == "broken" {
		return errors.New("fake adapter: cannot render")
	}
	var b strings.Builder
	for _, v := range md.Versions {
		if hidden[v.Version] {
			continue
		}
		b.WriteString(v.Version + "\n")
		for _, f := range v.Files {
			if !hidden[f.Path] {
				b.WriteString("  " + base + "/" + f.Path + "\n")
			}
		}
	}
	if b.Len() == 0 && len(md.Versions) > 0 {
		return ecosystem.ErrHidden
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func (a *fakeAdapter) Refuse(req ecosystem.Request, code, message string) ecosystem.Reply {
	status := http.StatusForbidden
	if code == ecosystem.CodeNotFound {
		status = http.StatusNotFound
	}
	return ecosystem.Reply{Status: status, ContentType: "text/plain", Body: []byte(code + ": " + message)}
}

// fakeAuth knows goodToken, which may pull from "main" only, denyToken, which may pull from nothing, and failToken,
// whose check fails.
type fakeAuth struct{ mayFail bool }

func (a *fakeAuth) Authenticate(_ context.Context, token string) (Caller, error) {
	switch token {
	case goodToken:
		return Caller{TokenID: "t1"}, nil
	case denyToken:
		return Caller{TokenID: "t2"}, nil
	case failToken:
		return Caller{}, errors.New("database locked")
	case "noid":
		return Caller{}, nil
	}
	return Caller{}, ErrUnauthenticated
}

func (a *fakeAuth) MayPull(_ context.Context, who Caller, mirror string) error {
	switch {
	case a.mayFail:
		return errors.New("database locked")
	case who.TokenID == "t1" && mirror == "main":
		return nil
	}
	return ErrForbidden
}

// fakeFeed reports the versions in listed, read an hour ago. A version in broken fails the lookup.
type fakeFeed struct {
	mu     sync.Mutex
	listed map[string]bool
	broken bool
}

func (f *fakeFeed) Lookup(_ context.Context, _, pkg, version string) (policy.Feed, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.broken {
		return policy.Feed{}, errors.New("feed table missing")
	}
	if f.listed[pkg+"@"+version] {
		return policy.Feed{Status: policy.FeedListed, ReadAt: testNow.Add(-time.Hour)}, nil
	}
	return policy.Feed{Status: policy.FeedNotListed, ReadAt: testNow.Add(-time.Hour)}, nil
}

// upDoc is one answer of the fake upstream.
type upDoc struct {
	body    []byte
	status  int
	modTime time.Time
}

// upstreamServer is the fake upstream. It counts the requests per path. While hold is set, a request under
// /files/ signals arrived and waits for hold to close.
type upstreamServer struct {
	*httptest.Server
	mu      sync.Mutex
	docs    map[string]upDoc
	hits    map[string]int
	hold    chan struct{}
	arrived chan struct{}
}

func newUpstream(t *testing.T) *upstreamServer {
	u := &upstreamServer{docs: map[string]upDoc{}, hits: map[string]int{}}
	u.Server = httptest.NewServer(http.HandlerFunc(u.serve))
	t.Cleanup(u.Close)
	return u
}

func (u *upstreamServer) serve(w http.ResponseWriter, r *http.Request) {
	u.mu.Lock()
	u.hits[r.URL.Path]++
	d, ok := u.docs[r.URL.Path]
	hold, arrived := u.hold, u.arrived
	u.mu.Unlock()
	if hold != nil && strings.HasPrefix(r.URL.Path, "/files/") {
		select {
		case arrived <- struct{}{}:
		default:
		}
		<-hold
	}
	if !ok {
		http.NotFound(w, r)
		return
	}
	if !d.modTime.IsZero() {
		w.Header().Set("Last-Modified", d.modTime.Format(http.TimeFormat))
	}
	status := d.status
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	_, _ = w.Write(d.body)
}

// anyHost returns a client that sends a request for any host to the fake upstream, as if every host the tests name
// were served there.
func (u *upstreamServer) anyHost() Doer {
	target, err := url.Parse(u.URL)
	if err != nil {
		panic(err)
	}
	c := u.Client()
	return doerFunc(func(r *http.Request) (*http.Response, error) {
		r.URL.Scheme, r.URL.Host = target.Scheme, target.Host
		return c.Do(r)
	})
}

func (u *upstreamServer) set(path string, d upDoc) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.docs[path] = d
}

func (u *upstreamServer) count(path string) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.hits[path]
}

func (u *upstreamServer) total() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	n := 0
	for _, c := range u.hits {
		n += c
	}
	return n
}

// repoURL is the public URL of the repository port in the tests.
const repoURL = "https://mirror.example"

// env is a core with its database, storage folder, and fake upstream.
type env struct {
	t        *testing.T
	core     *Core
	up       *upstreamServer
	st       *store.Store
	blobs    *blob.Store
	blobDir  string
	feed     *fakeFeed
	auth     *fakeAuth
	adapter  *fakeAdapter
	settings *config.Settings
}

// newEnv starts a core with one mirror "main" of package type typ. configure changes the settings first.
func newEnv(t *testing.T, typ string, configure func(*config.Settings)) *env {
	t.Helper()
	e := &env{t: t, up: newUpstream(t), feed: &fakeFeed{listed: map[string]bool{}}, auth: &fakeAuth{},
		adapter: &fakeAdapter{typ: typ, rewrites: true}}
	s := config.Defaults()
	s.Repository.PublicURL = repoURL
	mc := &config.Mirror{Type: typ, Upstream: e.up.URL, UpstreamAuth: "none", Packages: map[string]*config.Policy{}}
	if typ == "npm" || typ == "cargo" {
		mc.Policy.ExternalSources = "block"
	}
	s.Mirrors["main"] = mc
	if configure != nil {
		configure(s)
	}
	e.settings = s
	e.st, e.blobs, e.blobDir = openStores(t)
	log, err := audit.New(context.Background(), e.st, "node-1")
	if err != nil {
		t.Fatal(err)
	}
	doers := map[string]Doer{}
	for name := range s.Mirrors {
		doers[name] = e.up.anyHost()
	}
	e.core, err = New(Options{Settings: s, Store: e.st, Blobs: e.blobs, Audit: log, Auth: e.auth, Feed: e.feed,
		Upstreams: doers, Now: func() time.Time { return testNow }, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// openStores opens a database in a private folder and a storage folder.
func openStores(t *testing.T) (*store.Store, *blob.Store, string) {
	t.Helper()
	root := t.TempDir()
	key := filepath.Join(root, "database.key")
	if err := store.CreateKey(key); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(root, "data", "mirror.db"), key, store.Options{Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	dir := filepath.Join(root, "storage")
	bs, err := blob.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bs.Close() })
	return st, bs, dir
}

// get sends a GET for path below the mirror "main" with token, or with none.
func (e *env) get(path, token string) (int, string) {
	e.t.Helper()
	return e.do(http.MethodGet, "/"+e.adapter.typ+"/main/"+path, token)
}

// do sends a request for "/<type>/<mirror>/<rest>" to the core, as the repository port does from the loopback
// address, and writes the answer as the port writes it: the status and the body.
func (e *env) do(method, path, token string) (int, string) {
	e.t.Helper()
	parts := strings.SplitN(strings.TrimPrefix(path, "/"), "/", 3)
	if len(parts) != 3 || parts[0] != e.adapter.typ {
		e.t.Fatalf("path %q is not /%s/<mirror>/<rest>", path, e.adapter.typ)
	}
	return send(e.t, e.core, e.adapter, ecosystem.Pull{Mirror: parts[1], Method: method, Path: parts[2]}, token)
}

// send hands one request to the core from the loopback address and returns the status and the body the repository
// port writes for its answer.
func send(t *testing.T, c *Core, a ecosystem.Adapter, p ecosystem.Pull, token string) (int, string) {
	t.Helper()
	return sendFrom(t, c, a, p, token, netip.MustParseAddr("127.0.0.1"))
}

// sendFrom is send from the client address addr.
func sendFrom(t *testing.T, c *Core, a ecosystem.Adapter, p ecosystem.Pull, token string,
	addr netip.Addr) (int, string) {
	t.Helper()
	p.Adapter = a
	if token != "" {
		p.Token = ecosystem.NewToken(token)
	}
	ctx := WithClientAddress(context.Background(), addr)
	ans := c.Serve(ctx, p)
	if ans.Body != nil {
		defer func() { _ = ans.Body.Close() }()
	}
	switch ans.Outcome {
	case ecosystem.OutcomeServe:
		b, err := io.ReadAll(ans.Body)
		if err != nil {
			t.Fatal(err)
		}
		if ans.Length >= 0 && int64(len(b)) != ans.Length {
			t.Fatalf("body has %d bytes, the answer says %d", len(b), ans.Length)
		}
		return http.StatusOK, string(b)
	case ecosystem.OutcomeRefuse:
		reply := a.Refuse(ans.Parsed, ans.Code, ans.Message)
		return reply.Status, string(reply.Body)
	case ecosystem.OutcomeUnauthenticated:
		return http.StatusUnauthorized, ""
	case ecosystem.OutcomeDenied:
		return http.StatusForbidden, ""
	}
	t.Fatalf("answer without an outcome: %+v", ans)
	return 0, ""
}

// upFile is one package file of the fake upstream.
type upFile struct {
	name, content string
	// host, when set, is the host of the https URL the metadata names for the file.
	host      string
	published time.Time
	// hashes names the algorithms the metadata states: "sha256", "sha512", "sha1", or "none". Empty is sha512.
	hashes []string
}

// ver is one version of the fake upstream.
type ver struct {
	v         string
	published time.Time
	files     []upFile
	external  bool
}

// publish writes the document of pkg and its files to the upstream.
func (e *env) publish(pkg string, versions ...ver) {
	e.t.Helper()
	var out []ecosystem.Version
	for _, v := range versions {
		ev := ecosystem.Version{Package: pkg, Version: v.v, Published: v.published, ExternalSources: v.external}
		for _, f := range v.files {
			src := "/files/" + pkg + "/" + f.name
			at := e.up.URL
			if f.host != "" {
				at = "https://" + f.host
			}
			ef := ecosystem.File{Path: "file/" + pkg + "@" + v.v + "/" + f.name, Source: at + src,
				Published: f.published, Hashes: stated(f)}
			ev.Files = append(ev.Files, ef)
			e.up.set(src, upDoc{body: []byte(f.content)})
		}
		out = append(out, ev)
	}
	body, err := json.Marshal(out)
	if err != nil {
		e.t.Fatal(err)
	}
	e.up.set("/doc/"+pkg, upDoc{body: body})
}

func stated(f upFile) []ecosystem.Hash {
	algs := f.hashes
	if len(algs) == 0 {
		algs = []string{algSHA512}
	}
	var out []ecosystem.Hash
	for _, alg := range algs {
		switch alg {
		case algSHA512:
			s := sha512.Sum512([]byte(f.content))
			out = append(out, ecosystem.Hash{Algorithm: alg, Value: hex.EncodeToString(s[:])})
		case algSHA256:
			s := sha256.Sum256([]byte(f.content))
			out = append(out, ecosystem.Hash{Algorithm: alg, Value: hex.EncodeToString(s[:])})
		case "other":
			out = append(out, ecosystem.Hash{Algorithm: "md5", Value: "00"})
		}
	}
	return out
}

// entries returns the audit log, oldest first.
func (e *env) entries() []store.AuditEntry {
	e.t.Helper()
	list, err := e.st.AuditEntries(context.Background(), store.AuditFilter{}, store.AuditPage{Oldest: true,
		Limit: store.MaxAuditPage})
	if err != nil {
		e.t.Fatal(err)
	}
	return list
}

// kinds returns "<kind> <code>" of every entry of the audit log.
func (e *env) kinds() []string {
	var out []string
	for _, x := range e.entries() {
		out = append(out, x.Kind+" "+x.Code)
	}
	return out
}

func days(n int) time.Duration { return time.Duration(n) * 24 * time.Hour }

// old and young are publish times before and inside the default cooldown of 3 days.
var (
	old   = testNow.Add(-days(30))
	young = testNow.Add(-days(1))
)
