// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package feed

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

var (
	t1 = time.Date(2025, 9, 8, 18, 0, 0, 123456789, time.UTC)
	t2 = t1.Add(time.Hour)
	t3 = t2.Add(time.Hour)
)

// loadNPM fills the npm directory: chalk 5.6.1, every version of debug, a vulnerability that is not malware, and a
// MAL record whose package is of another ecosystem.
func loadNPM(e *env) {
	e.bucket.put("npm", "MAL-2025-1", t1, "npm", "chalk", `"versions":["5.6.1"]`)
	e.bucket.put("npm", "MAL-2025-2", t2, "npm", "debug", ranges("SEMVER", "introduced:0"))
	e.bucket.put("npm", "GHSA-1", t3, "npm", "lodash", `"versions":["4.17.20"]`)
	e.bucket.put("npm", "MAL-2025-3", t1, "PyPI", "chalk", `"versions":["5.6.0"]`)
}

func wantStatus(t *testing.T, got Answer, status Status, reports ...string) {
	t.Helper()
	if got.Status != status || !slices.Equal(got.Reports, reports) {
		t.Errorf("answer %+v, want status %d with reports %v", got, status, reports)
	}
}

func TestFirstLoad(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "npm", "oci", "npm")
	if a := e.lookup("npm", "express", "5.3.0"); a.Status != Unavailable || !a.ReadAt.IsZero() {
		t.Errorf("before the first update: %+v, want Unavailable", a)
	}
	if read, err := e.feed.LastRead(context.Background()); err != nil || !read.IsZero() {
		t.Errorf("LastRead before the first update = %v, %v", read, err)
	}
	loadNPM(e)
	e.mustUpdate()
	wantStatus(t, e.lookup("npm", "chalk", "5.6.1"), Reported, "MAL-2025-1")
	wantStatus(t, e.lookup("npm", "chalk", "5.6.0"), NotReported)
	wantStatus(t, e.lookup("npm", "debug", "4.4.2"), Reported, "MAL-2025-2")
	wantStatus(t, e.lookup("npm", "lodash", "4.17.20"), NotReported)
	if a := e.lookup("npm", "chalk", "5.6.0"); !a.ReadAt.Equal(testNow) {
		t.Errorf("ReadAt = %v, want the start of the update %v", a.ReadAt, testNow)
	}
	checkFirstFetches(t, e)
	// A type that is not read has no data; a type without an OSV ecosystem has none to miss.
	wantStatus(t, e.lookup("pypi", "chalk", "5.6.0"), Unavailable)
	if a := e.lookup("oci", "library/pause", "3.10"); a.Status != NotReported || !a.ReadAt.Equal(testNow) {
		t.Errorf("oci: %+v, want NotReported now", a)
	}
	// A restart reads the time of the last update from the database.
	e.feed = e.open("npm")
	if read, err := e.feed.LastRead(context.Background()); err != nil || !read.Equal(testNow) {
		t.Errorf("LastRead after a restart = %v, %v; want %v", read, err, testNow)
	}
	wantStatus(t, e.lookup("npm", "chalk", "5.6.0"), NotReported)
}

// checkFirstFetches: the first update reads the archive and fetches no record one by one.
func checkFirstFetches(t *testing.T, e *env) {
	t.Helper()
	if n := e.bucket.count("/npm/all.zip"); n != 1 {
		t.Errorf("all.zip fetched %d times, want 1", n)
	}
	for _, id := range []string{"GHSA-1", "MAL-2025-1", "MAL-2025-2", "MAL-2025-3"} {
		if n := e.bucket.count("/npm/" + id + ".json"); n != 0 {
			t.Errorf("%s was fetched %d times", id, n)
		}
	}
	if r := e.lastRun(); !r.Archive || r.Stored != 3 || r.Err != nil || r.Type != "npm" || !r.Start.Equal(testNow) {
		t.Errorf("result of the first update: %+v", r)
	}
}

func TestIncrementalUpdate(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "npm")
	loadNPM(e)
	e.mustUpdate()

	// An unchanged list is answered with 304, and nothing is fetched again.
	e.advance(time.Hour)
	e.mustUpdate()
	if n := e.bucket.count("/npm/MAL-2025-1.json") + e.bucket.count("/npm/all.zip"); n != 1 {
		t.Errorf("an unchanged list fetched %d records and archives, want only the first archive", n)
	}
	if a := e.lookup("npm", "chalk", "5.6.0"); !a.ReadAt.Equal(testNow.Add(time.Hour)) {
		t.Errorf("a 304 did not move the read time: %+v", a)
	}

	// A changed record and a new one are fetched; a record the list no longer names, and whose file is gone, is
	// removed.
	e.advance(time.Hour)
	e.bucket.put("npm", "MAL-2025-1", t3, "npm", "chalk", `"versions":["5.6.1","5.6.2"]`)
	e.bucket.put("npm", "MAL-2025-4", t3, "npm", "@scope/left", `"versions":["1.0.0"]`)
	e.bucket.remove("npm", "MAL-2025-2")
	e.mustUpdate()
	if r := e.lastRun(); r.Archive || r.Stored != 2 || !slices.Equal(r.Removed, []string{"MAL-2025-2"}) {
		t.Errorf("result of the increment: %+v", r)
	}
	for path, want := range map[string]int{"/npm/MAL-2025-1.json": 1, "/npm/MAL-2025-2.json": 1,
		"/npm/MAL-2025-3.json": 0, "/npm/MAL-2025-4.json": 1, "/npm/all.zip": 1} {
		if n := e.bucket.count(path); n != want {
			t.Errorf("%s fetched %d times, want %d", path, n, want)
		}
	}
	wantStatus(t, e.lookup("npm", "chalk", "5.6.2"), Reported, "MAL-2025-1")
	wantStatus(t, e.lookup("npm", "@scope/left", "1.0.0"), Reported, "MAL-2025-4")
	wantStatus(t, e.lookup("npm", "debug", "4.4.2"), NotReported)
}

func TestBrokenFeedKeepsState(t *testing.T) {
	t.Parallel()
	big := `{"id":"MAL-2025-1","modified":"2025-09-08T18:00:00Z","x":"` + strings.Repeat("a", MaxRecordSize) + `"}`
	cases := []struct {
		name   string
		broken func(b *bucket)
		want   string
	}{
		{"list status", func(b *bucket) { b.answer("/npm/modified_id.csv", http.StatusInternalServerError, "") },
			"status 500"},
		{"list line", func(b *bucket) { b.setExtra("npm", "not a line\n") }, "has no comma"},
		{"list order", func(b *bucket) { b.setExtra("npm", "2030-01-01T00:00:00Z,MAL-9\n") }, "newer than the line"},
		{"record missing", func(b *bucket) {
			b.put("npm", "MAL-2025-1", t3, "npm", "chalk")
			b.answer("/npm/MAL-2025-1.json", http.StatusNotFound, "")
		},
			"status 404"},
		{"record broken", func(b *bucket) { b.putBody("npm", "MAL-2025-1", t3, `{"id":"MAL-2025-1",`) },
			"not valid JSON"},
		{"record of another id", func(b *bucket) {
			b.putBody("npm", "MAL-2025-1", t3, `{"id":"MAL-2025-9","modified":"2030-01-01T00:00:00Z"}`)
		}, "holds the record MAL-2025-9"},
		{"record older than the list", func(b *bucket) {
			b.putBody("npm", "MAL-2025-1", t3, `{"id":"MAL-2025-1","modified":"2025-09-08T18:00:00Z"}`)
		}, "older than its list says"},
		{"record too large", func(b *bucket) { b.putBody("npm", "MAL-2025-1", t3, big) }, errTooLarge.Error()},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, "npm")
			loadNPM(e)
			e.mustUpdate()
			e.advance(time.Hour)
			c.broken(e.bucket)
			err := e.update()
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Update = %v, want an error with %q", err, c.want)
			}
			// The old state stays, and so does its read time.
			a := e.lookup("npm", "chalk", "5.6.1")
			wantStatus(t, a, Reported, "MAL-2025-1")
			if !a.ReadAt.Equal(testNow) {
				t.Errorf("a failed update moved the read time to %v", a.ReadAt)
			}
			if read, _ := e.feed.LastRead(context.Background()); !read.Equal(testNow) {
				t.Errorf("LastRead = %v after a failed update", read)
			}
		})
	}
}

func TestFirstLoadFails(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "npm")
	for i := range 2 * batchSize {
		e.bucket.put("npm", fmt.Sprintf("MAL-2025-%d", i+10), t1, "npm", fmt.Sprintf("p%d", i), `"versions":["1.0.0"]`)
	}
	// The archive lacks one record, and its fetch fails.
	e.bucket.setStale("npm", "MAL-2025-300", nil)
	e.bucket.answer("/npm/MAL-2025-300.json", http.StatusServiceUnavailable, "")
	if err := e.update(); err == nil || !strings.Contains(err.Error(), "status 503") {
		t.Fatalf("Update = %v, want status 503", err)
	}
	// Without a complete read the data is unavailable, but what the archive held reports.
	wantStatus(t, e.lookup("npm", "express", "5.3.0"), Unavailable)
	wantStatus(t, e.lookup("npm", "p0", "1.0.0"), Reported, "MAL-2025-10")
	e.bucket.clear("/npm/MAL-2025-300.json")
	e.mustUpdate()
	wantStatus(t, e.lookup("npm", "p290", "1.0.0"), Reported, "MAL-2025-300")
	wantStatus(t, e.lookup("npm", "express", "5.3.0"), NotReported)
	times, err := e.st.FeedRecordTimes(context.Background(), "npm")
	if err != nil || len(times) != 2*batchSize {
		t.Errorf("stored %d records, %v; want %d", len(times), err, 2*batchSize)
	}
	if n := e.bucket.count("/npm/MAL-2025-10.json"); n != 0 {
		t.Errorf("a record of the archive was fetched %d times", n)
	}
}

func TestStaleFeedIsUnavailable(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "npm")
	loadNPM(e)
	e.mustUpdate()
	e.bucket.answer("/npm/modified_id.csv", http.StatusBadGateway, "")
	e.advance(24 * time.Hour)
	_ = e.update()
	wantStatus(t, e.lookup("npm", "chalk", "5.6.0"), NotReported)
	e.advance(time.Second)
	_ = e.update()
	wantStatus(t, e.lookup("npm", "chalk", "5.6.0"), Unavailable)
	// Old data still names malware.
	wantStatus(t, e.lookup("npm", "chalk", "5.6.1"), Reported, "MAL-2025-1")
	// Data from the future is not current either.
	e.advance(-25*time.Hour - time.Second)
	wantStatus(t, e.lookup("npm", "chalk", "5.6.0"), Unavailable)
}

func TestNewReportQuarantinesCachedVersion(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "npm")
	e.cache("npm", "chalk", "5.6.0", 1)
	e.cache("npm", "chalk", "5.6.1", 2)
	e.cache("npm", "express", "5.3.0", 3)
	loadNPM(e)
	e.mustUpdate()
	if m := e.mark(2); m.Report != "MAL-2025-1" || m.Version != "5.6.1" || !m.MarkedAt.Equal(testNow) {
		t.Errorf("mark of chalk 5.6.1 = %+v", m)
	}
	if e.mark(1).Report != "" || e.mark(3).Report != "" {
		t.Errorf("a file that no record reports was marked")
	}

	e.advance(time.Hour)
	e.bucket.put("npm", "MAL-2025-5", t3, "npm", "chalk", `"versions":["5.6.0"]`)
	e.mustUpdate()
	if m := e.mark(1); m.Report != "MAL-2025-5" || !m.MarkedAt.Equal(testNow.Add(time.Hour)) {
		t.Errorf("mark of chalk 5.6.0 = %+v", m)
	}
	wantStatus(t, e.lookup("npm", "chalk", "5.6.0"), Reported, "MAL-2025-5")
	e.advance(time.Hour)
	e.mustUpdate()
	if n := e.markCount(); n != 2 {
		t.Errorf("the audit function ran %d times, want once per new mark", n)
	}
}

func TestMarkFailureKeepsNoMark(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "npm")
	e.cache("npm", "chalk", "5.6.1", 2)
	loadNPM(e)
	e.markErr = errors.New("audit down")
	if err := e.update(); err == nil || !strings.Contains(err.Error(), "audit down") {
		t.Fatalf("Update = %v, want the error of the audit log", err)
	}
	if e.mark(2).Report != "" {
		t.Error("a mark without its audit log entry was kept")
	}
	if a := e.lookup("npm", "chalk", "5.6.0"); a.Status != Unavailable {
		t.Errorf("a failed check of the cache moved the read time: %+v", a)
	}
	if r := e.lastRun(); r.Err == nil {
		t.Errorf("the audit log entry of the update has no error: %+v", r)
	}
}

func TestUpdateAuditFailure(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "npm")
	loadNPM(e)
	e.auditErr = errors.New("audit down")
	if err := e.update(); err == nil || !strings.Contains(err.Error(), "audit log entry of the update") {
		t.Fatalf("Update = %v, want the error of the audit log", err)
	}
	wantStatus(t, e.lookup("npm", "chalk", "5.6.0"), Unavailable)
}

func TestWithdrawnAndNotEvaluated(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "npm")
	e.cache("npm", "old", "1.0.0", 1)
	e.cache("npm", "later", "1.0.0", 2)
	e.cache("npm", "eco", "2.0.0", 3)
	e.bucket.put("npm", "MAL-2025-1", t1, "npm", "old", `"versions":["1.0.0"]`)
	e.bucket.putBody("npm", "MAL-2025-1", t1, strings.Replace(e.bucket.records["npm"]["MAL-2025-1"].body, `"affected"`,
		`"withdrawn":"2025-10-01T00:00:00Z","affected"`, 1))
	e.bucket.putBody("npm", "MAL-2025-2", t1, `{"id":"MAL-2025-2","modified":"`+t1.Format(time.RFC3339Nano)+
		`","withdrawn":"2026-12-19T13:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"later"},`+
		`"versions":["1.0.0"]}]}`)
	e.bucket.put("npm", "MAL-2025-3", t1, "npm", "eco", ranges("ECOSYSTEM", "introduced:1.0.0", "fixed:3.0.0"))
	e.mustUpdate()
	wantStatus(t, e.lookup("npm", "old", "1.0.0"), NotReported)
	wantStatus(t, e.lookup("npm", "later", "1.0.0"), Reported, "MAL-2025-2")
	wantStatus(t, e.lookup("npm", "eco", "2.0.0"), NotEvaluated, "MAL-2025-3")
	if e.mark(1).Report != "" || e.mark(2).Report != "MAL-2025-2" || e.mark(3).Report != "MAL-2025-3" {
		t.Errorf("marks: old %+v, later %+v, eco %+v", e.mark(1), e.mark(2), e.mark(3))
	}
	e.advance(time.Hour)
	wantStatus(t, e.lookup("npm", "later", "1.0.0"), NotReported)
}

func TestNamesOfEachType(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "pypi", "cargo", "nuget", "go", "maven")
	e.bucket.put("PyPI", "MAL-1", t1, "PyPI", "Some_.Package", `"versions":["1.0"]`)
	e.bucket.put("crates.io", "MAL-2", t1, "crates.io", "Foo_Bar", `"versions":["1.0.0"]`)
	e.bucket.put("NuGet", "MAL-3", t1, "NuGet", "Foo.Bar", `"versions":["1.0"]`)
	e.bucket.put("Go", "MAL-4", t1, "Go", "example.com/M", `"versions":["1.2.3"]`)
	e.bucket.put("Maven", "MAL-5", t1, "Maven", "org.x:y", `"versions":["1.0"]`)
	e.mustUpdate()
	wantStatus(t, e.lookup("pypi", "some-package", "1.0.0"), Reported, "MAL-1")
	wantStatus(t, e.lookup("cargo", "foo-bar", "1.0.0"), Reported, "MAL-2")
	wantStatus(t, e.lookup("nuget", "foo.bar", "1.0.0.0"), Reported, "MAL-3")
	wantStatus(t, e.lookup("go", "example.com/M", "v1.2.3"), Reported, "MAL-4")
	wantStatus(t, e.lookup("go", "example.com/m", "v1.2.3"), NotReported)
	wantStatus(t, e.lookup("maven", "org.x:y", "1.0.0"), Reported, "MAL-5")
	read, err := e.feed.LastRead(context.Background())
	if err != nil || !read.Equal(testNow) {
		t.Errorf("LastRead = %v, %v", read, err)
	}
}

func TestOneTypeFails(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "npm", "pypi")
	loadNPM(e)
	e.bucket.put("PyPI", "MAL-2025-3", t1, "PyPI", "chalk", `"versions":["5.6.0"]`)
	e.bucket.answer("/PyPI/modified_id.csv", http.StatusForbidden, "")
	if err := e.update(); err == nil || !strings.Contains(err.Error(), "PyPI") {
		t.Fatalf("Update = %v, want the error of PyPI", err)
	}
	wantStatus(t, e.lookup("npm", "chalk", "5.6.0"), NotReported)
	if read, _ := e.feed.LastRead(context.Background()); !read.IsZero() {
		t.Errorf("LastRead = %v while PyPI was never read", read)
	}
	e.bucket.clear("/PyPI/modified_id.csv")
	e.advance(time.Hour)
	e.mustUpdate()
	if read, _ := e.feed.LastRead(context.Background()); !read.Equal(testNow.Add(time.Hour)) {
		t.Errorf("LastRead = %v, want the oldest read time", read)
	}
}
