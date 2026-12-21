// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/hostcall"
	"github.com/tobias-nawa/mirror/internal/release"
	"github.com/tobias-nawa/mirror/internal/release/releasetest"
	"github.com/tobias-nawa/mirror/internal/releasefiles"
)

// fakeExport is an OSV export with one MAL record for demo 1.0.0 in the npm folder. It answers once release is
// closed.
type fakeExport struct {
	*httptest.Server
	release chan struct{}
}

func newFakeExport(t *testing.T) *fakeExport {
	t.Helper()
	modified := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano)
	record := `{"id":"MAL-2026-1","modified":"` + modified + `","affected":[{"package":{"ecosystem":"npm",` +
		`"name":"demo"},"versions":["1.0.0"]}]}`
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("MAL-2026-1.json")
	if err == nil {
		_, err = w.Write([]byte(record))
	}
	if err == nil {
		err = zw.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{"/npm/modified_id.csv": modified + ",MAL-2026-1\n", "/npm/all.zip": buf.String(),
		"/npm/MAL-2026-1.json": record}
	e := &fakeExport{release: make(chan struct{})}
	e.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-e.release:
		case <-r.Context().Done():
			return
		}
		body, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(e.Close)
	return e
}

// doer sends every request to the fake export.
func (e *fakeExport) doer() doerFunc {
	c, host := e.Client(), strings.TrimPrefix(e.URL, "http://")
	return func(req *http.Request) (*http.Response, error) {
		req.URL.Scheme, req.URL.Host = "http", host
		return c.Do(req)
	}
}

func TestServeReadsTheFeed(t *testing.T) {
	export := newFakeExport(t)
	up := newFakeRegistry(t)
	r := startServe(t, testConfig(t, t.TempDir(), ""), up, func(o *startOptions) {
		o.feed, o.feedClient, o.feedURL = nil, export.doer(), "https://osv.example"
	})
	token := r.pullToken()

	// Before the first load the node is not ready, and every version is blocked.
	r.want(r.url("repository", "/readyz"), "", http.StatusServiceUnavailable, "not ready")
	r.want(r.url("repository", "/npm/npmjs/demo/-/demo-1.0.0.tgz"), token, http.StatusServiceUnavailable,
		"feed-unavailable")

	close(export.release)
	deadline := time.Now().Add(10 * time.Second)
	for {
		if code, _ := r.get(r.url("repository", "/readyz"), ""); code == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("not ready 10 seconds after the export answered:\n%s", r.stderr)
		}
		time.Sleep(20 * time.Millisecond)
	}
	r.want(r.url("repository", "/npm/npmjs/demo/-/demo-1.0.0.tgz"), token, http.StatusForbidden, "malware")
	if read, err := r.n.feed.LastRead(context.Background()); err != nil || read.IsZero() {
		t.Errorf("LastRead = %v, %v", read, err)
	}
	r.stop()
	if r.n.updater != nil {
		t.Error("the updater still runs after the stop")
	}
}

func TestStopFeedDeadline(t *testing.T) {
	// An update that does not stop by the deadline fails the stop; the database still closes.
	n := openNode(t)
	n.updater = &feedRunner{cancel: func() {}, done: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := n.shutdown(ctx); err == nil || !strings.Contains(err.Error(), "did not stop") || n.st != nil {
		t.Errorf("shutdown = %v, store %v", err, n.st)
	}
	n = openNode(t)
	n.paths.database = "\x00/mirror.db"
	if err := n.openCore(startOptions{}); err == nil || !strings.Contains(err.Error(), "temp folder") {
		t.Errorf("openCore with a bad temp folder: %v", err)
	}
}

// TestShutdownStopsTheFeedFirst: the stop cancels the updater before the ports drain, so an updater that ended by
// then is never reported as late, even when the deadline passed while the ports drained.
func TestShutdownStopsTheFeedFirst(t *testing.T) {
	for range 50 {
		done := make(chan struct{})
		n := &node{updater: &feedRunner{cancel: func() { close(done) }, done: done}}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := n.shutdown(ctx); err != nil {
			t.Fatalf("shutdown = %v", err)
		}
	}
}

// releasePage serves the folder of the newest release of mirror, signed by signer.
func releasePage(t *testing.T, signer releasetest.Signer, published time.Time) *httptest.Server {
	t.Helper()
	files := signer.Folder(releasetest.Release{Version: "v0.4.2", Sequence: 17, Published: published, Schema: 1,
		Files: map[string][]byte{"mirror_v0.4.2_linux_amd64": []byte("program")}}, time.Now().Add(-time.Hour))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, ok := files[strings.TrimPrefix(r.URL.Path, "/releases/latest/download/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestUpdateCheckCommand checks mirror update check against a running mirror: the result before the first check,
// a check with --now that finds a newer version, --json, and the entry of an update that mirror update left.
func TestUpdateCheckCommand(t *testing.T) {
	old := version
	version = "v0.4.1"
	t.Cleanup(func() { version = old })
	path, r := serveWithRelease(t)
	var stdout, stderr bytes.Buffer
	if code := runUpdateCheck([]string{"--config", path}, &stdout, &stderr); code != exitOK ||
		!strings.Contains(stdout.String(), "last check  none yet") || !strings.Contains(stdout.String(), "next check") {
		t.Fatalf("before the first check = %d:\n%s%s", code, &stdout, &stderr)
	}
	stdout.Reset()
	if code := runUpdateCheck([]string{"--config", path, "--now"}, &stdout, &stderr); code != hostcall.ExitAttention ||
		!strings.Contains(stdout.String(), "newest      v0.4.2, released") ||
		!strings.Contains(stdout.String(), "offered     from") {
		t.Fatalf("--now = %d:\n%s%s", code, &stdout, &stderr)
	}
	stdout.Reset()
	var u hostcall.UpdateCheck
	if code := runUpdateCheck([]string{"--config", path, "--json"}, &stdout, &stderr); code != hostcall.ExitAttention ||
		json.Unmarshal(stdout.Bytes(), &u) != nil || u.Outcome != "available" || u.Running != "v0.4.1" {
		t.Errorf("--json = %d: %s", code, &stdout)
	}
	if code := runUpdateCheck([]string{"--config", path, "extra"}, &stdout, &stderr); code != exitUsage {
		t.Errorf("an argument: %d", code)
	}
	r.stop()
	if code := runUpdateCheck([]string{"--config", path}, &stdout, &stderr); code != hostcall.ExitNotRunning {
		t.Errorf("a stopped mirror: %d", code)
	}
}

// serveWithRelease starts a mirror with its local socket, a release page with v0.4.2, the keys of that page, and a
// file updated in the folder of the database, which the start must record and remove.
func serveWithRelease(t *testing.T) (string, *running) {
	t.Helper()
	signer := releasetest.NewSigner()
	page := releasePage(t, signer, time.Now().Add(-4*24*time.Hour))
	root := t.TempDir()
	path := testConfig(t, root, fmt.Sprintf("\n[host]\nsocket_dir = %q\n", filepath.ToSlash(socketDir(t))))
	// The file updated counts only in the data folder of the installation; one next to the database is not read.
	db, inst := filepath.Join(root, "data", "db"), filepath.Join(root, "installation")
	for _, d := range []string{db, inst} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	updated, err := release.Updated{From: "v0.4.0", To: "v0.4.1", Time: time.Now(), Account: "root"}.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inst, release.UpdatedFile), updated, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(db, release.UpdatedFile), []byte("not read\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	keys := signer.Keys()
	r := startServe(t, path, newFakeRegistry(t), func(o *startOptions) {
		o.noLocal, o.updatedDir = false, inst
		o.updateSource = releasefiles.Online{Client: page.Client(), Base: page.URL + "/releases"}
		o.updateCheck = func(in release.Input, st release.State, req release.Request) (release.Result, error) {
			return release.CheckWith(keys, in, st, req)
		}
	})
	if _, err := os.Stat(filepath.Join(db, release.UpdatedFile)); err != nil {
		t.Errorf("the file next to the database: %v", err)
	}
	if _, err := os.Stat(filepath.Join(inst, release.UpdatedFile)); !os.IsNotExist(err) ||
		!strings.Contains(r.stderr.String(), "recorded the update of mirror") {
		t.Errorf("the file updated: %v\n%s", err, r.stderr)
	}
	return path, r
}

// TestUpdateCheckOff checks that with update.check = false the command says so and --now is refused.
func TestUpdateCheckOff(t *testing.T) {
	root := t.TempDir()
	path := testConfig(t, root, fmt.Sprintf("\n[host]\nsocket_dir = %q\n[update]\ncheck = false\n",
		filepath.ToSlash(socketDir(t))))
	startServe(t, path, newFakeRegistry(t), func(o *startOptions) { o.noLocal = false })
	var stdout, stderr bytes.Buffer
	if code := runUpdateCheck([]string{"--config", path}, &stdout, &stderr); code != exitOK ||
		!strings.Contains(stdout.String(), "off (update.check = false)") {
		t.Errorf("off = %d:\n%s%s", code, &stdout, &stderr)
	}
	if code := runUpdateCheck([]string{"--config", path, "--now"}, &stdout, &stderr); code != exitFail ||
		!strings.Contains(stderr.String(), "update.check is false") {
		t.Errorf("--now while off = %d: %s", code, &stderr)
	}
}

// TestServeRefusesABrokenUpdatedFile checks that a file updated that does not parse stops the start.
func TestServeRefusesABrokenUpdatedFile(t *testing.T) {
	root := t.TempDir()
	path := testConfig(t, root, "")
	db := filepath.Join(root, "data", "db")
	if err := os.MkdirAll(db, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(db, release.UpdatedFile), []byte("broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var stderr syncBuffer
	code := serve(ctx, path, &stderr, startOptions{anyPort: true, feedClient: offline{}, noLocal: true,
		updatedDir: db})
	if code != exitFail || !strings.Contains(stderr.String(), "updated") ||
		!strings.Contains(stderr.String(), "is not valid") {
		t.Errorf("serve = %d:\n%s", code, stderr.String())
	}
}

// TestInstalledData checks that a program that mirror install did not place reads no file updated.
func TestInstalledData(t *testing.T) {
	if dir, err := installedData(); dir != "" || err != nil {
		t.Errorf("the test program: %q, %v", dir, err)
	}
}

// TestUpdateRows checks the lines of mirror update check for each result.
func TestUpdateRows(t *testing.T) {
	at := time.Date(2026, 12, 21, 4, 12, 0, 0, time.UTC)
	text := func(u hostcall.UpdateCheck) string {
		var b strings.Builder
		for _, r := range updateRows(u) {
			b.WriteString(r[0] + "=" + r[1] + "\n")
		}
		return b.String()
	}
	for _, c := range []struct {
		u    hostcall.UpdateCheck
		want []string
	}{
		{hostcall.UpdateCheck{Enabled: true, Running: "v0.4.1", CheckedAt: at, Outcome: "failed", Reason: "fetch: 502",
			Next: at.Add(24 * time.Hour)}, []string{"newest=unknown", "last check=2026-12-21 04:12 UTC, failed",
			"reason=fetch: 502", "next check=2026-12-22 04:12 UTC"}},
		{hostcall.UpdateCheck{Enabled: true, Running: "v0.4.1", CheckedAt: at, Outcome: "cooldown", Newest: "v0.4.2",
			Published: at, Offered: at.Add(72 * time.Hour), Freshness: "expired"}, []string{
			"newest=v0.4.2, released 2026-12-21 04:12 UTC", "offered=from 2026-12-24 04:12 UTC",
			"freshness=newest release unknown: expired"}},
		{hostcall.UpdateCheck{Enabled: true, Running: "v0.4.2", CheckedAt: at, Outcome: "newest", Newest: "v0.4.2",
			Published: at}, []string{"newest=v0.4.2, released"}},
	} {
		got := text(c.u)
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("rows lack %q:\n%s", w, got)
			}
		}
		if c.u.Outcome == "newest" && strings.Contains(got, "offered") {
			t.Errorf("an offer for the newest:\n%s", got)
		}
	}
}
