// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package feed

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestReadEntryAfterTheTimeLimit checks that the read of an archive stops between two entries when the update ran
// out of time, instead of reading on past its limit.
func TestReadEntryAfterTheTimeLimit(t *testing.T) {
	e := newEnv(t, "npm")
	z := zipOf(t, [2]string{"MAL-2025-1.json", recordJSON("MAL-2025-1", t1, "chalk")})
	zr, err := zip.NewReader(bytes.NewReader([]byte(z)), int64(len(z)))
	if err != nil {
		t.Fatal(err)
	}
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := e.feed.readEntry(ended, "npm", zr.File[0], "MAL-2025-1", time.Time{}); !errors.Is(err,
		context.Canceled) || !strings.Contains(err.Error(), "the archive of npm") {
		t.Errorf("readEntry with an ended context = %v", err)
	}
}

// TestReloadKeepsTheStoredReadTime checks that a type that a reload adds back counts with the read time stored in
// the database: data that is fresh stays usable without waiting for the next update.
func TestReloadKeepsTheStoredReadTime(t *testing.T) {
	e := newEnv(t, "npm", "pypi")
	loadNPM(e)
	e.bucket.put("PyPI", "MAL-2025-9", t1, "PyPI", "evil", `"versions":["1.0"]`)
	e.mustUpdate()
	// A restart with npm only, then a reload that adds pypi again.
	e.feed = e.open("npm")
	ctx := context.Background()
	commit, err := e.feed.PrepareReload(ctx, Settings{Types: []string{"npm", "pypi"}, MaxAge: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	commit()
	if read, _ := e.feed.LastRead(ctx); !read.Equal(testNow) {
		t.Errorf("LastRead after the reload = %v, want the stored %v", read, testNow)
	}
	if got := e.feed.ReadTimes(); len(got) != 2 || !got["npm"].Equal(testNow) || !got["pypi"].Equal(testNow) {
		t.Errorf("ReadTimes = %v", got)
	}
	wantStatus(t, e.lookup("pypi", "evil", "1.0"), Reported, "MAL-2025-9")
}

// TestRecordConnectionLost checks that a record whose fetch loses the connection fails the update and keeps the old
// state, as a record that answers with an error status does.
func TestRecordConnectionLost(t *testing.T) {
	e := newEnv(t, "npm")
	loadNPM(e)
	e.mustUpdate()
	e.advance(time.Hour)
	e.bucket.put("npm", "MAL-2025-4", t3, "npm", "left", `"versions":["1.0.0"]`)
	e.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/npm/MAL-2025-4.json" {
			e.bucket.ServeHTTP(w, r)
			return
		}
		if conn, _, err := http.NewResponseController(w).Hijack(); err == nil {
			_ = conn.Close()
		}
	})
	err := e.update()
	if err == nil || !strings.Contains(err.Error(), "record MAL-2025-4 of npm") {
		t.Fatalf("Update = %v, want the error of the record", err)
	}
	wantStatus(t, e.lookup("npm", "left", "1.0.0"), NotReported)
	if read, _ := e.feed.LastRead(context.Background()); !read.Equal(testNow) {
		t.Errorf("LastRead = %v after a failed update, want %v", read, testNow)
	}
}

// TestDatabaseFailsDuringRecords closes the database while single records are fetched: the update stops with the
// error of the write and does not move the read time.
func TestDatabaseFailsDuringRecords(t *testing.T) {
	e := newEnv(t, "npm")
	st := newStoreFile(t)
	t.Cleanup(func() { _ = st.Close() })
	e.feed.opts.Store = st
	loadNPM(e)
	e.mustUpdate()
	e.advance(time.Hour)
	e.bucket.put("npm", "MAL-2025-4", t3, "npm", "left", `"versions":["1.0.0"]`)
	var once sync.Once
	e.bucket.onServe = func(p string) {
		if p == "/npm/MAL-2025-4.json" {
			once.Do(func() { _ = st.Close() })
		}
	}
	err := e.update()
	if err == nil || !strings.Contains(err.Error(), "feed: the update of npm stopped") {
		t.Errorf("Update on a database closed during the records = %v", err)
	}
	if read, _ := e.feed.LastRead(context.Background()); !read.Equal(testNow) {
		t.Errorf("LastRead = %v after a failed update, want %v", read, testNow)
	}
}
