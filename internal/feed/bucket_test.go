// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package feed

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

// testNow is the clock of the tests.
var testNow = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

// bucket is a fake OSV export: per directory a set of records, from which it builds modified_id.csv newest first.
// Every path in override answers with its status and body instead.
type bucket struct {
	mu       sync.Mutex
	records  map[string]map[string]bucketRecord // directory, id
	extra    map[string]string                  // directory -> lines added to the end of the list
	override map[string]bucketAnswer            // path
	hits     map[string]int
	// stamp is the Last-Modified time of every list. Each change of a record moves it by a minute.
	stamp time.Time
	// onServe, when set, runs before every answer, with the path.
	onServe func(path string)
}

type bucketRecord struct {
	modified time.Time
	body     string
}

type bucketAnswer struct {
	status int
	body   string
}

func newBucket(t *testing.T) (*bucket, *httptest.Server) {
	b := &bucket{records: map[string]map[string]bucketRecord{}, extra: map[string]string{},
		override: map[string]bucketAnswer{}, hits: map[string]int{}, stamp: testNow.Add(-time.Hour)}
	srv := httptest.NewServer(b)
	t.Cleanup(srv.Close)
	return b, srv
}

func (b *bucket) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.hits[r.URL.Path]++
	if b.onServe != nil {
		b.onServe(r.URL.Path)
	}
	if a, ok := b.override[r.URL.Path]; ok {
		w.WriteHeader(a.status)
		_, _ = w.Write([]byte(a.body))
		return
	}
	dir, name, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if name == "modified_id.csv" {
		stamp := b.stamp.Format(http.TimeFormat)
		if r.Header.Get("If-Modified-Since") == stamp {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Last-Modified", stamp)
		_, _ = w.Write([]byte(b.list(dir)))
		return
	}
	rec, ok := b.records[dir][strings.TrimSuffix(name, ".json")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	_, _ = w.Write([]byte(rec.body))
}

// list builds modified_id.csv of dir, newest first.
func (b *bucket) list(dir string) string {
	type line struct {
		t  time.Time
		id string
	}
	var lines []line
	for id, rec := range b.records[dir] {
		lines = append(lines, line{rec.modified, id})
	}
	slices.SortFunc(lines, func(x, y line) int {
		if c := y.t.Compare(x.t); c != 0 {
			return c
		}
		return strings.Compare(x.id, y.id)
	})
	var sb strings.Builder
	for _, l := range lines {
		fmt.Fprintf(&sb, "%s,%s\n", l.t.Format(time.RFC3339Nano), l.id)
	}
	sb.WriteString(b.extra[dir])
	return sb.String()
}

// put stores a MAL record of one package, with the given extra members of its affected element.
func (b *bucket) put(dir, id string, modified time.Time, eco, name string, members ...string) {
	pkg := fmt.Sprintf(`"package":{"ecosystem":%q,"name":%q}`, eco, name)
	body := fmt.Sprintf(`{"id":%q,"modified":%q,"affected":[{%s}]}`, id, modified.Format(time.RFC3339Nano),
		strings.Join(append([]string{pkg}, members...), ","))
	b.putBody(dir, id, modified, body)
}

func (b *bucket) putBody(dir, id string, modified time.Time, body string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.records[dir] == nil {
		b.records[dir] = map[string]bucketRecord{}
	}
	b.records[dir][id] = bucketRecord{modified: modified, body: body}
	b.stamp = b.stamp.Add(time.Minute)
}

func (b *bucket) remove(dir, id string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.records[dir], id)
	b.stamp = b.stamp.Add(time.Minute)
}

func (b *bucket) setExtra(dir, lines string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.extra[dir] = lines
	b.stamp = b.stamp.Add(time.Minute)
}

func (b *bucket) answer(path string, status int, body string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.override[path] = bucketAnswer{status: status, body: body}
}

func (b *bucket) clear(path string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.override, path)
}

func (b *bucket) count(path string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.hits[path]
}

// env is a feed on a fake bucket and a new database, with a clock the test moves.
type env struct {
	t      *testing.T
	st     *store.Store
	bucket *bucket
	srv    *httptest.Server
	mu     sync.Mutex
	now    time.Time
	marks  []store.QuarantineMark
	feed   *Feed
}

func newEnv(t *testing.T, types ...string) *env {
	t.Helper()
	e := &env{t: t, st: newStore(t), now: testNow}
	e.bucket, e.srv = newBucket(t)
	e.feed = e.open(types...)
	return e
}

// open builds a feed on the database of e, as a restart would.
func (e *env) open(types ...string) *Feed {
	e.t.Helper()
	f, err := New(context.Background(), e.options(types...))
	if err != nil {
		e.t.Fatal(err)
	}
	return f
}

func (e *env) options(types ...string) Options {
	return Options{Store: e.st, Client: e.srv.Client(), BaseURL: e.srv.URL + "/", Types: types,
		MaxAge: 24 * time.Hour, Marked: e.marked, Now: e.clock, Workers: 3, Logger: slog.New(slog.DiscardHandler)}
}

func (e *env) clock() time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.now
}

func (e *env) advance(d time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = e.now.Add(d)
}

func (e *env) marked(_ context.Context, _ *store.Agreed, m store.QuarantineMark) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.marks = append(e.marks, m)
	return nil
}

func (e *env) markCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.marks)
}

func (e *env) update() error {
	return e.feed.Update(context.Background())
}

func (e *env) mustUpdate() {
	e.t.Helper()
	if err := e.update(); err != nil {
		e.t.Fatalf("Update: %v", err)
	}
}

// lookup asks the feed and fails the test on an error.
func (e *env) lookup(typ, pkg, version string) Answer {
	e.t.Helper()
	a, err := e.feed.Lookup(context.Background(), typ, pkg, version)
	if err != nil {
		e.t.Fatalf("Lookup(%s, %s, %s): %v", typ, pkg, version, err)
	}
	return a
}

// cache writes a hash record, as the download of a file does.
func (e *env) cache(typ, pkg, version string, sum byte) {
	e.t.Helper()
	r := store.HashRecord{HashKey: store.HashKey{Type: typ, Package: pkg, Version: version, File: "f-" + version},
		SHA256: [32]byte{sum}, Size: 1, FirstSeen: testNow, Source: store.FromUpstream}
	err := e.st.WriteAgreed(context.Background(), func(a *store.Agreed) error {
		return a.PutHashRecord(context.Background(), r)
	})
	if err != nil {
		e.t.Fatal(err)
	}
}

// mark returns the quarantine mark of the file with the hash byte sum, or the zero mark.
func (e *env) mark(sum byte) store.QuarantineMark {
	m, _ := e.st.QuarantineMark(context.Background(), [32]byte{sum})
	return m
}

func newStore(t *testing.T) *store.Store {
	t.Helper()
	st := newStoreFile(t)
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	})
	return st
}

// newStoreFile opens a new database that the test closes itself.
func newStoreFile(t *testing.T) *store.Store {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data")
	key := filepath.Join(filepath.Dir(dir), "database.key")
	if err := store.CreateKey(key); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "mirror.db"), key, store.Options{Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	return st
}
