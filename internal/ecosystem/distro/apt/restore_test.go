// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package apt

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// memLog is an IndexLog in memory: one path per folder, newest first.
type memLog struct {
	mu      sync.Mutex
	paths   map[string][]IndexPath // by mirror and upstream
	writes  int
	reads   int
	max     int // the limit of the last write
	readErr error
	ctxLive bool // whether the context of the last write was still live
}

func newMemLog() *memLog { return &memLog{paths: map[string][]IndexPath{}} }

func (l *memLog) Record(ctx context.Context, mirror, upstream string, p IndexPath, max int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.writes++
	l.max = max
	l.ctxLive = ctx.Err() == nil
	key := mirror + " " + upstream
	out := []IndexPath{p}
	for _, q := range l.paths[key] {
		if q.Dir != p.Dir {
			out = append(out, q)
		}
	}
	l.paths[key] = out
}

func (l *memLog) Paths(_ context.Context, mirror, upstream string, _ int) ([]IndexPath, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reads++
	return append([]IndexPath(nil), l.paths[mirror+" "+upstream]...), l.readErr
}

func (l *memLog) add(dir, path string) {
	l.Record(context.Background(), "m", "https://m.example/", IndexPath{Dir: dir, Path: path}, 10)
}

func adapterWithLog(t *testing.T, l IndexLog, now *time.Time) *Adapter {
	t.Helper()
	a, err := New(Options{Normalize: normalize, VersionKey: versionKey, Indexes: l,
		Now: func() time.Time { return *now }})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// listedPath is the entry of the unpacked index of archive, which the index log stores.
const listedPath = "dists/trixie/main/binary-amd64/Packages"

// After a restart, a package of an index that a client fetched before is found: the adapter checks the stored path
// against the Release file and reads the index. The folder that served the package is marked in the log.
func TestRestoreAfterRestart(t *testing.T) {
	f, l, now := newFake(), newMemLog(), time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	c := []byte("deb")
	gz := archive(f, deb{"demo", "1", "pool/demo.deb", sum(c)})
	before := adapterWithLog(t, l, &now)
	before.SetMaxIndexPaths(77)
	ctx, cancel := context.WithCancel(context.Background())
	byHash := amd64 + "by-hash/SHA256/" + sum(packagesText(deb{"demo", "1", "pool/demo.deb", sum(c)}))
	for _, p := range []string{gz, gz, byHash} {
		if _, err := before.Metadata(ctx, f, fileReq(IndexPackage, p)); err != nil {
			t.Fatal(err)
		}
	}
	cancel()
	want := IndexPath{Dir: amd64, Path: listedPath}
	if l.writes != 1 || !l.ctxLive || l.max != 77 || l.paths["m https://m.example/"][0] != want {
		t.Fatalf("the log has %d writes, live %v, max %d: %+v", l.writes, l.ctxLive, l.max, l.paths)
	}
	after := adapterWithLog(t, l, &now)
	md, err := after.Metadata(context.Background(), f, fileReq("", "pool/demo.deb"))
	if v, _ := one(t, md); err != nil || v.Package != "demo" {
		t.Fatalf("after the restart: %+v, %v", md, err)
	}
	if got := l.paths["m https://m.example/"][0]; !got.Used || l.writes != 2 {
		t.Errorf("the folder that served a package is not marked: %+v, %d writes", got, l.writes)
	}
	wantUnlisted(t, after, f, fileReqOn("n", "", "pool/demo.deb"))
	// The restored index is in memory now: a package it does not name reads no Release file.
	n := f.count("dists/trixie/InRelease")
	wantUnlisted(t, after, f, fileReq("", "pool/none.deb"))
	if f.count("dists/trixie/InRelease") != n {
		t.Error("a package of no index read the Release file again")
	}
}

// A stored path that its Release file no longer lists is checked at most once in absentTTL, and a package of no
// index is still blocked. The stored paths are read from the log once, and again after a change.
func TestRestoreUnlisted(t *testing.T) {
	f, l, now := newFake(), newMemLog(), time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	archive(f)
	l.add("dists/old/main/binary-amd64/", "dists/old/main/binary-amd64/Packages")
	l.add("dists/trixie/", "dists/trixie/Contents-amd64.gz")
	l.add("", "../evil")
	a := adapterWithLog(t, l, &now)
	for range 3 {
		wantUnlisted(t, a, f, fileReq("", "pool/demo.deb"))
	}
	if n := f.count("dists/old/InRelease"); n != 1 || l.reads != 1 {
		t.Errorf("the Release file of a stored path was read %d times, the log %d times, want 1 and 1", n, l.reads)
	}
	now = now.Add(absentTTL)
	wantUnlisted(t, a, f, fileReq("", "pool/demo.deb"))
	if n := f.count("dists/old/InRelease"); n != 2 {
		t.Errorf("after absentTTL the Release file was read %d times in all, want 2", n)
	}
	if _, err := a.Metadata(context.Background(), f, fileReq(IndexPackage, amd64+"Packages.gz")); err != nil {
		t.Fatal(err)
	}
	wantUnlisted(t, a, f, fileReq("", "pool/demo.deb"))
	if l.reads != 2 {
		t.Errorf("the log was read %d times after a change, want 2", l.reads)
	}
}

func TestRestoreErrors(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	l := newMemLog()
	l.readErr = errors.New("database down")
	if _, err := adapterWithLog(t, l, &now).Metadata(ctx, newFake(), fileReq("", "pool/x.deb")); err == nil ||
		!strings.Contains(err.Error(), "index log") {
		t.Errorf("an unreadable log: %v", err)
	}
	for _, tt := range []struct {
		name  string
		setup func(*fake)
		code  string
	}{
		{"Release unreachable", func(f *fake) {
			f.fail("dists/trixie/InRelease", ecosystem.Errorf(ecosystem.CodeUpstreamUnavailable, "x"))
		}, ecosystem.CodeUpstreamUnavailable},
		{"index unreadable", func(f *fake) {
			f.fail(amd64+"by-hash/SHA256/"+sum(nil), ecosystem.Errorf(ecosystem.CodeSizeLimit, "x"))
		}, ecosystem.CodeSizeLimit},
	} {
		f, l := newFake(), newMemLog()
		archive(f)
		l.add(amd64, listedPath)
		tt.setup(f)
		a := adapterWithLog(t, l, &now)
		_, err := a.Metadata(ctx, f, fileReq("", "pool/x.deb"))
		wantCode(t, err, tt.code)
		if a.state.has(scope{mirror: "m", upstream: "https://m.example/"}.key(), amd64) {
			t.Errorf("%s: a folder whose index was not read is held", tt.name)
		}
	}
}

// After an upstream error, a stored folder is held back for retryAfterError, with an error and not with an unlisted
// answer, and it is checked again after that.
func TestRestoreRetriesAfterError(t *testing.T) {
	f, l, now := newFake(), newMemLog(), time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	c := []byte("deb")
	archive(f, deb{"demo", "1", "pool/demo.deb", sum(c)})
	l.add(amd64, listedPath)
	a := adapterWithLog(t, l, &now)
	f.fail("dists/trixie/InRelease", ecosystem.Errorf(ecosystem.CodeUpstreamUnavailable, "x"))
	for range 2 {
		_, err := a.Metadata(context.Background(), f, fileReq("", "pool/demo.deb"))
		wantCode(t, err, ecosystem.CodeUpstreamUnavailable)
	}
	if n := f.count("dists/trixie/InRelease"); n != 1 {
		t.Errorf("the Release file was fetched %d times within retryAfterError, want 1", n)
	}
	f.fail("dists/trixie/InRelease", nil)
	now = now.Add(retryAfterError)
	md, err := a.Metadata(context.Background(), f, fileReq("", "pool/demo.deb"))
	if v, _ := one(t, md); err != nil || v.Package != "demo" {
		t.Errorf("after retryAfterError: %+v, %v", md, err)
	}
}

// A request that finds the restore of a folder running waits for it and gets the package, and the Release file is
// fetched once.
func TestRestoreWaitsForRunning(t *testing.T) {
	f, l, now := newFake(), newMemLog(), time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	c := []byte("deb")
	archive(f, deb{"demo", "1", "pool/demo.deb", sum(c)})
	l.add(amd64, listedPath)
	a := adapterWithLog(t, l, &now)
	g := &gate{fake: f, path: "./dists/trixie/InRelease", entered: make(chan struct{}), release: make(chan struct{})}
	results := make(chan error, 2)
	ask := func() {
		md, err := a.Metadata(context.Background(), g, fileReq("", "pool/demo.deb"))
		if err == nil && (len(md.Versions) != 1 || md.Versions[0].Package != "demo") {
			err = errors.New("the package was not found")
		}
		results <- err
	}
	go ask()
	<-g.entered
	go ask()
	select {
	case err := <-results:
		t.Fatalf("the second request did not wait for the restore: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(g.release)
	for range 2 {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
	if n := f.count("dists/trixie/InRelease"); n != 1 {
		t.Errorf("the Release file was fetched %d times, want 1", n)
	}
}

// gate holds the first fetch of path until release closes.
type gate struct {
	*fake
	path             string
	once             sync.Once
	entered, release chan struct{}
}

func (g *gate) Get(ctx context.Context, source, accept string) (io.ReadCloser, error) {
	if source == g.path {
		g.once.Do(func() {
			close(g.entered)
			<-g.release
		})
	}
	return g.fake.Get(ctx, source, accept)
}

func (g *gate) GetDecoded(ctx context.Context, source, encoding string, limit int64) (io.ReadCloser, error) {
	return g.fake.GetDecoded(ctx, source, encoding, limit)
}
