// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package feed

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

// zipOf builds a zip archive with the given entries, in order.
func zipOf(t *testing.T, entries ...[2]string) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		w, err := zw.Create(e[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(e[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func recordJSON(id string, modified time.Time, name string) string {
	return `{"id":"` + id + `","modified":"` + modified.Format(time.RFC3339Nano) +
		`","affected":[{"package":{"ecosystem":"npm","name":"` + name + `"},"versions":["1.0.0"]}]}`
}

func TestArchiveRefused(t *testing.T) {
	good := recordJSON("MAL-2025-1", t1, "chalk")
	cases := []struct {
		name  string
		setup func(e *env)
		want  string
	}{
		{"status", func(e *env) { e.bucket.answer("/npm/all.zip", http.StatusNotFound, "") }, "status 404"},
		{"announced too large", func(e *env) { e.feed.retune(func(t *tuning) { t.maxArchiveSize = 10 }) }, "max_archive_size"},
		{"not a zip", func(e *env) { e.bucket.answer("/npm/all.zip", http.StatusOK, "not a zip") }, "not a zip"},
		{"too many entries", func(e *env) { e.setMaxEntries(e.t, 1) }, "the limit is 1"},
		{"claims a huge count", func(e *env) {
			z := []byte(zipOf(t, [2]string{"MAL-2025-1.json", good}))
			size := binary.LittleEndian.Uint32(z[len(z)-10:])
			end := uint64(len(z) - endLen)
			e.bucket.answer("/npm/all.zip", http.StatusOK, string(z[:end])+
				string(zip64Tail(end, 1<<40, uint64(size), end-uint64(size))))
		}, "names 1099511627776 entries"},
		{"record twice", func(e *env) {
			e.bucket.answer("/npm/all.zip", http.StatusOK, zipOf(t, [2]string{"MAL-2025-1.json", good},
				[2]string{"MAL-2025-1.json", good}))
		}, "twice"},
		{"bad id", func(e *env) {
			e.bucket.answer("/npm/all.zip", http.StatusOK, zipOf(t, [2]string{"MAL-a b.json", good}))
		}, "outside the OSV id set"},
		{"entry too large", func(e *env) {
			e.bucket.answer("/npm/all.zip", http.StatusOK, zipOf(t, [2]string{"MAL-2025-1.json",
				strings.Repeat(" ", MaxRecordSize+1)}))
		}, "the limit is"},
		{"broken entry", func(e *env) {
			e.bucket.answer("/npm/all.zip", http.StatusOK, zipOf(t, [2]string{"MAL-2025-1.json", "{"}))
		}, "not valid JSON"},
		{"unknown compression", func(e *env) {
			var buf bytes.Buffer
			zw := zip.NewWriter(&buf)
			w, _ := zw.CreateRaw(&zip.FileHeader{Name: "MAL-2025-1.json", Method: 99})
			_, _ = w.Write([]byte(good))
			_ = zw.Close()
			e.bucket.answer("/npm/all.zip", http.StatusOK, buf.String())
		}, "algorithm"},
		{"wrong checksum", func(e *env) {
			var buf bytes.Buffer
			zw := zip.NewWriter(&buf)
			w, _ := zw.CreateRaw(&zip.FileHeader{Name: "MAL-2025-1.json", Method: zip.Store, CRC32: 1,
				CompressedSize64: uint64(len(good)), UncompressedSize64: uint64(len(good))})
			_, _ = w.Write([]byte(good))
			_ = zw.Close()
			e.bucket.answer("/npm/all.zip", http.StatusOK, buf.String())
		}, "checksum"},
		{"broken directory header", func(e *env) {
			// The end record is intact, so only archive/zip finds the header that is not one.
			z := []byte(zipOf(t, [2]string{"MAL-2025-1.json", good}))
			z[binary.LittleEndian.Uint32(z[len(z)-6:])] = 'X'
			e.bucket.answer("/npm/all.zip", http.StatusOK, string(z))
		}, "is not a zip file"},
		{"no temp folder", func(e *env) { _ = os.Remove(e.tmp) }, "temp file"},
		{"time limit", func(e *env) { e.feed.opts.UpdateTimeout = time.Nanosecond }, "deadline"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, "npm")
			e.bucket.put("npm", "MAL-2025-1", t1, "npm", "chalk", `"versions":["1.0.0"]`)
			c.setup(e)
			err := e.update()
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Update = %v, want an error with %q", err, c.want)
			}
			wantStatus(t, e.lookup("npm", "express", "1.0.0"), Unavailable)
			if left, _ := filepath.Glob(filepath.Join(e.tmp, "*")); len(left) != 0 {
				t.Errorf("files left in the temp folder: %v", left)
			}
		})
	}
}

// setMaxEntries lowers maxArchiveEntries for the test.
func (e *env) setMaxEntries(t *testing.T, n int) {
	old := maxArchiveEntries
	maxArchiveEntries = n
	t.Cleanup(func() { maxArchiveEntries = old })
	e.bucket.put("npm", "MAL-2025-2", t1, "npm", "debug", `"versions":["1.0.0"]`)
}

func TestArchiveTooLargeWhileRead(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "npm")
	e.bucket.put("npm", "MAL-2025-1", t1, "npm", "chalk", `"versions":["1.0.0"]`)
	e.feed.retune(func(t *tuning) { t.maxArchiveSize = 100 })
	// A chunked answer announces no length.
	e.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "all.zip") {
			w.(http.Flusher).Flush()
			_, _ = w.Write(bytes.Repeat([]byte("x"), 1000))
			return
		}
		e.bucket.ServeHTTP(w, r)
	})
	if err := e.update(); err == nil || !strings.Contains(err.Error(), "larger than feed.max_archive_size") {
		t.Fatalf("Update = %v", err)
	}
}

// TestArchiveLimitDuringReload checks that a download keeps the limit it started with: a reload that lowers
// feed.max_archive_size while the archive is on its way counts from the next download.
func TestArchiveLimitDuringReload(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "npm")
	e.bucket.put("npm", "MAL-2025-1", t1, "npm", "chalk", `"versions":["1.0.0"]`)
	e.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "all.zip") {
			e.feed.retune(func(t *tuning) { t.maxArchiveSize = 10 })
		}
		e.bucket.ServeHTTP(w, r)
	})
	e.mustUpdate()
	wantStatus(t, e.lookup("npm", "chalk", "1.0.0"), Reported, "MAL-2025-1")
}

func TestArchiveOlderThanList(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "npm")
	e.bucket.put("npm", "MAL-2025-1", t2, "npm", "chalk", `"versions":["1.0.0","2.0.0"]`)
	e.bucket.put("npm", "MAL-2025-2", t1, "npm", "debug", `"versions":["1.0.0"]`)
	e.bucket.setStale("npm", "MAL-2025-1", &bucketRecord{body: recordJSON("MAL-2025-1", t1, "chalk")})
	e.mustUpdate()
	wantStatus(t, e.lookup("npm", "chalk", "2.0.0"), Reported, "MAL-2025-1")
	if n := e.bucket.count("/npm/MAL-2025-1.json"); n != 1 {
		t.Errorf("the record the archive has in an older state was fetched %d times, want 1", n)
	}
	if n := e.bucket.count("/npm/MAL-2025-2.json"); n != 0 {
		t.Errorf("a current record of the archive was fetched %d times", n)
	}
}

func TestManyChangesTakeTheArchive(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "npm")
	e.feed.retune(func(t *tuning) { t.maxChanged = 2 })
	loadNPM(e)
	e.mustUpdate()
	e.advance(time.Hour)
	for _, id := range []string{"MAL-2025-1", "MAL-2025-2", "MAL-2025-3"} {
		e.bucket.put("npm", id, t3, "npm", "left-"+id, `"versions":["1.0.0"]`)
	}
	e.mustUpdate()
	if n := e.bucket.count("/npm/all.zip"); n != 2 || !e.lastRun().Archive {
		t.Errorf("all.zip fetched %d times, result %+v; want a second archive", n, e.lastRun())
	}
	wantStatus(t, e.lookup("npm", "left-MAL-2025-3", "1.0.0"), Reported, "MAL-2025-3")
	wantStatus(t, e.lookup("npm", "chalk", "5.6.1"), NotReported)

	// An archive that lacks more records than an increment fetches fails the update.
	e.advance(time.Hour)
	for _, id := range []string{"MAL-2025-4", "MAL-2025-5", "MAL-2025-6"} {
		e.bucket.put("npm", id, t3, "npm", "x", `"versions":["1.0.0"]`)
		e.bucket.setStale("npm", id, nil)
	}
	if err := e.update(); err == nil || !strings.Contains(err.Error(), "lacks 3 records") {
		t.Errorf("Update = %v, want the archive to lack 3 records", err)
	}
}

func TestUnreadableRecord(t *testing.T) {
	t.Parallel()
	// Schema version 2 is refused by ParseRecord; the package names are still read.
	unreadable := func(id, eco, name string) string {
		return `{"id":"` + id + `","modified":"` + t1.Format(time.RFC3339Nano) + `","schema_version":"2.0.0",` +
			`"affected":[{"package":{"ecosystem":"` + eco + `","name":"` + name + `"}},{"package":7},` +
			`{"package":{"name":"Other_Name"}}]}`
	}
	e := newEnv(t, "npm")
	e.cache("npm", "evil", "3.1.0", 1)
	e.bucket.putBody("npm", "MAL-2025-7", t1, unreadable("MAL-2025-7", "npm", "evil"))
	e.mustUpdate()
	for _, pkg := range []string{"evil", "Other_Name"} {
		a := e.lookup("npm", pkg, "3.1.0")
		if a.Status != NotEvaluated || a.Detail != DetailUnreadable {
			t.Errorf("%s: %+v, want every version blocked as unreadable", pkg, a)
		}
	}
	if r := e.lastRun(); len(r.Unreadable) != 1 || r.Unreadable[0] != "MAL-2025-7" {
		t.Errorf("result %+v, want the unreadable record", r)
	}
	if e.mark(1).Report != "MAL-2025-7" {
		t.Errorf("the cached file of an unreadable record was not marked: %+v", e.mark(1))
	}
	// The alert feed-record-unreadable stays while the database holds such a record (internal/service, feedAlerts).
	for eco, want := range map[string]bool{"npm": true, "PyPI": false} {
		var has bool
		err := e.st.WriteAgreed(t.Context(), func(ag *store.Agreed) error {
			var err error
			has, err = ag.HasUnreadableFeedRecord(t.Context(), eco)
			return err
		})
		if err != nil || has != want {
			t.Errorf("HasUnreadableFeedRecord(%s) = %v, %v; want %v", eco, has, err, want)
		}
	}

	// An increment reads an unreadable record the same way.
	e.advance(time.Hour)
	e.bucket.putBody("npm", "MAL-2025-8", t2, strings.Replace(unreadable("MAL-2025-8", "npm", "worse"),
		t1.Format(time.RFC3339Nano), t2.Format(time.RFC3339Nano), 1))
	e.mustUpdate()
	if a := e.lookup("npm", "worse", "1.0.0"); a.Detail != DetailUnreadable {
		t.Errorf("worse: %+v", a)
	}

	// A record whose packages cannot be named fails the update of the type.
	e.advance(time.Hour)
	e.bucket.putBody("npm", "MAL-2025-9", t3, `{"id":"MAL-2025-9","schema_version":"2.0.0","affected":[`+
		`{"package":{"ecosystem":"PyPI","name":"x"}}]}`)
	if err := e.update(); err == nil || !strings.Contains(err.Error(), "schema version") {
		t.Errorf("Update = %v, want the parse error", err)
	}
}

func TestUnreadableRecordRules(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, data string
		listed     time.Time
		ok         bool
	}{
		{"own time", `{"id":"MAL-1","modified":"2025-01-01T00:00:00Z","affected":[{"package":{"name":"a"}}]}`,
			time.Time{}, true},
		{"listed time", `{"affected":[{"package":{"name":"a"}}]}`, t1, true},
		{"no time", `{"affected":[{"package":{"name":"a"}}]}`, time.Time{}, false},
		{"other id", `{"id":"MAL-2","affected":[{"package":{"name":"a"}}]}`, t1, false},
		{"not an object", `[1]`, t1, false},
		{"bad name", `{"affected":[{"package":{"name":""}}]}`, t1, false},
		{"other ecosystem", `{"affected":[{"package":{"ecosystem":"Go","name":"a"}}]}`, t1, false},
	}
	for _, c := range cases {
		if _, ok := unreadableRecord("npm", "MAL-1", []byte(c.data), c.listed); ok != c.ok {
			t.Errorf("%s: ok = %v, want %v", c.name, ok, c.ok)
		}
	}
}

func TestLeftoverArchivesRemoved(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "npm")
	left := filepath.Join(e.tmp, archivePrefix+"x.zip")
	other := filepath.Join(e.tmp, "keep")
	for _, p := range []string{left, other} {
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	e.open("npm")
	if _, err := os.Stat(left); !os.IsNotExist(err) {
		t.Errorf("a left archive is still there: %v", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Errorf("another file was removed: %v", err)
	}
	// A left archive that cannot be removed stops the start.
	if err := os.Mkdir(left, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(left, "f"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(context.Background(), e.options("npm")); err == nil {
		t.Error("New started with an archive it cannot remove")
	}
}

func TestArchiveConnectionLost(t *testing.T) {
	t.Parallel()
	for name, header := range map[string]bool{"before the answer": false, "in the body": true} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, "npm")
			e.bucket.put("npm", "MAL-2025-1", t1, "npm", "chalk", `"versions":["1.0.0"]`)
			e.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !strings.HasSuffix(r.URL.Path, "all.zip") {
					e.bucket.ServeHTTP(w, r)
					return
				}
				if header {
					w.Header().Set("Content-Length", "1000")
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("PK"))
					w.(http.Flusher).Flush()
				}
				conn, _, err := http.NewResponseController(w).Hijack()
				if err == nil {
					_ = conn.Close()
				}
			})
			if err := e.update(); err == nil || !strings.Contains(err.Error(), "the archive of npm") {
				t.Fatalf("Update = %v", err)
			}
			if left, _ := filepath.Glob(filepath.Join(e.tmp, "*")); len(left) != 0 {
				t.Errorf("files left in the temp folder: %v", left)
			}
		})
	}
}

func TestArchiveDatabaseFails(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "npm")
	for i := range batchSize + 1 {
		e.bucket.put("npm", fmt.Sprintf("MAL-2025-%d", i+10), t1, "npm", fmt.Sprintf("p%d", i), `"versions":["1"]`)
	}
	st := newStoreFile(t)
	e.feed.opts.Store = st
	e.bucket.onServe = func(p string) {
		if p == "/npm/all.zip" {
			_ = st.Close()
		}
	}
	if err := e.update(); err == nil || !strings.HasPrefix(err.Error(), "feed: ") {
		t.Errorf("Update on a database closed during the archive: %v", err)
	}
}

func TestSourceWriteFails(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "npm")
	loadNPM(e)
	st := newStoreFile(t)
	e.feed.opts.Store = st
	e.onUpdated = func() { _ = st.Close() }
	if err := e.update(); err == nil || !strings.HasPrefix(err.Error(), "feed: ") {
		t.Errorf("Update = %v", err)
	}
	if read, _ := e.feed.LastRead(context.Background()); !read.IsZero() {
		t.Errorf("LastRead = %v after the read time was not stored", read)
	}
}
