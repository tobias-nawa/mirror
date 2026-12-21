// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package feed

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// listOf builds a modified_id.csv list that names ids, all at the time at.
func listOf(at time.Time, ids ...string) string {
	var b strings.Builder
	for _, id := range ids {
		fmt.Fprintf(&b, "%s,%s\n", at.Format(time.RFC3339Nano), id)
	}
	return b.String()
}

// wantKept checks that a failed update kept the data and the read time of the update before.
func wantKept(t *testing.T, e *env, err error, want string, read time.Time) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("Update = %v, want an error with %q", err, want)
	}
	if got, _ := e.feed.LastRead(context.Background()); !got.Equal(read) {
		t.Errorf("LastRead = %v, want %v", got, read)
	}
	wantStatus(t, e.lookup("npm", "chalk", "5.6.1"), Reported, "MAL-2025-1")
}

func TestListWithoutMALKeepsRecords(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "npm")
	loadNPM(e)
	e.mustUpdate()
	e.advance(time.Hour)
	e.bucket.answer("/npm/modified_id.csv", http.StatusOK, listOf(t1, "GHSA-1"))
	wantKept(t, e, e.update(), "names no MAL record", testNow)
}

func TestListLeavesOutTooMany(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "npm")
	var ids []string
	for i := range 300 {
		id := fmt.Sprintf("MAL-2025-%d", i+10)
		ids = append(ids, id)
		e.bucket.put("npm", id, t1, "npm", fmt.Sprintf("p%d", i), `"versions":["1.0.0"]`)
	}
	e.bucket.put("npm", "MAL-2025-1", t1, "npm", "chalk", `"versions":["5.6.1"]`)
	e.mustUpdate()
	e.advance(time.Hour)
	// 301 stored records allow four to be left out.
	e.bucket.answer("/npm/modified_id.csv", http.StatusOK, listOf(t1, append(ids[5:], "MAL-2025-1")...))
	wantKept(t, e, e.update(), "leaves out 5 stored records, the limit is 4", testNow)
	wantStatus(t, e.lookup("npm", "p0", "1.0.0"), Reported, "MAL-2025-10")

	// Four left out are checked by three workers; the first error stops the check of the rest.
	e.feed.opts.Workers = 3
	e.bucket.answer("/npm/modified_id.csv", http.StatusOK, listOf(t1, append(ids[4:], "MAL-2025-1")...))
	for _, id := range ids[:4] {
		e.bucket.answer("/npm/"+id+".json", http.StatusInternalServerError, "")
	}
	wantKept(t, e, e.update(), "status 500", testNow)
	wantStatus(t, e.lookup("npm", "p0", "1.0.0"), Reported, "MAL-2025-10")
}

func TestRecordLeftOutButThere(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "npm")
	loadNPM(e)
	e.mustUpdate()
	e.advance(time.Hour)
	// The list leaves out MAL-2025-2, but its file is still there: it stays.
	e.bucket.answer("/npm/modified_id.csv", http.StatusOK, listOf(t1, "MAL-2025-1", "MAL-2025-3"))
	e.mustUpdate()
	wantStatus(t, e.lookup("npm", "debug", "4.4.2"), Reported, "MAL-2025-2")
	if r := e.lastRun(); len(r.Removed) != 0 {
		t.Errorf("result %+v, want nothing removed", r)
	}
	// An answer other than 200 or 404 stops the update.
	e.advance(time.Hour)
	e.bucket.answer("/npm/MAL-2025-2.json", http.StatusInternalServerError, "")
	wantKept(t, e, e.update(), "status 500", testNow.Add(time.Hour))
	wantStatus(t, e.lookup("npm", "debug", "4.4.2"), Reported, "MAL-2025-2")
}

func TestRemoveGoneConnectionFails(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "npm")
	loadNPM(e)
	e.mustUpdate()
	e.advance(time.Hour)
	e.bucket.answer("/npm/modified_id.csv", http.StatusOK, listOf(t1, "MAL-2025-1", "MAL-2025-3"))
	e.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/npm/MAL-2025-2.json" {
			e.bucket.ServeHTTP(w, r)
			return
		}
		if conn, _, err := http.NewResponseController(w).Hijack(); err == nil {
			_ = conn.Close()
		}
	})
	wantKept(t, e, e.update(), "record MAL-2025-2 of npm", testNow)
}

func TestTokenLikeIDSkipped(t *testing.T) {
	t.Parallel()
	// Built at run time, so no scanner takes it for a token.
	odd := "MAL-2025-" + strings.Join([]string{"MIRROR", "API", "x"}, "_")
	e := newEnv(t, "npm")
	loadNPM(e)
	e.bucket.put("npm", odd, t1, "npm", "odd", `"versions":["1.0.0"]`)
	e.mustUpdate()
	if r := e.lastRun(); r.Skipped != 2 || r.Stored != 3 {
		t.Errorf("result %+v, want the id skipped in the list and in the archive", r)
	}
	wantStatus(t, e.lookup("npm", "odd", "1.0.0"), NotReported)
	// An increment skips it too.
	e.advance(time.Hour)
	e.bucket.put("npm", odd, t2, "npm", "odd", `"versions":["1.0.0"]`)
	e.mustUpdate()
	if r := e.lastRun(); r.Skipped != 1 || r.Stored != 0 {
		t.Errorf("result %+v", r)
	}
}

func TestRemovalNeedsTheAuditEntry(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "npm")
	loadNPM(e)
	e.mustUpdate()
	e.advance(time.Hour)
	e.bucket.remove("npm", "MAL-2025-2")
	// A file cached after the last update, of a record that this update removes, is not marked.
	e.cache("npm", "debug", "4.4.2", 7)
	e.auditErr = errors.New("audit down")
	wantKept(t, e, e.update(), "audit down", testNow)
	wantStatus(t, e.lookup("npm", "debug", "4.4.2"), Reported, "MAL-2025-2")

	e.auditErr = nil
	e.mustUpdate()
	wantStatus(t, e.lookup("npm", "debug", "4.4.2"), NotReported)
	if r := e.lastRun(); len(r.Removed) != 1 || r.Removed[0] != "MAL-2025-2" {
		t.Errorf("result %+v, want MAL-2025-2 removed", r)
	}
	if m := e.mark(7); m.Report != "" {
		t.Errorf("a removed record marked a file: %+v", m)
	}
}

func TestArchiveWithRecordsTheListLeavesOut(t *testing.T) {
	t.Parallel()
	e := newEnv(t, "npm")
	loadNPM(e)
	e.mustUpdate()
	e.advance(time.Hour)
	e.feed.retune(func(t *tuning) { t.maxChanged = 2 })
	for _, id := range []string{"MAL-2025-4", "MAL-2025-5", "MAL-2025-6", "MAL-2025-7", "MAL-2025-8"} {
		e.bucket.put("npm", id, t3, "npm", "n"+id, `"versions":["1.0.0"]`)
	}
	// Three changes take the archive, which holds two records that the list leaves out.
	e.bucket.answer("/npm/modified_id.csv", http.StatusOK, listOf(t3, "MAL-2025-4", "MAL-2025-5", "MAL-2025-6")+
		listOf(t2, "MAL-2025-2")+listOf(t1, "MAL-2025-1", "MAL-2025-3"))
	wantKept(t, e, e.update(), "leaves out 2 stored records", testNow)
}
