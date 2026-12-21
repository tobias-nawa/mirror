// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package apt

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// memLog is an IndexLog in memory, as the database keeps it: one path per folder, newest first.
type memLog struct {
	mu      sync.Mutex
	paths   map[string][]string // by mirror and upstream
	writes  int
	readErr error
	ctxLive bool // whether the context of the last write was still live
}

func newMemLog() *memLog { return &memLog{paths: map[string][]string{}} }

func (l *memLog) Record(ctx context.Context, mirror, upstream, dir, path string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.writes++
	l.ctxLive = ctx.Err() == nil
	key := mirror + " " + upstream
	out := []string{path}
	for _, p := range l.paths[key] {
		if d, _ := splitPath(p); d != dir {
			out = append(out, p)
		}
	}
	l.paths[key] = out
}

func (l *memLog) Paths(_ context.Context, mirror, upstream string) ([]string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.paths[mirror+" "+upstream]...), l.readErr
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

// After a restart, a package of an index that a client fetched before is found: the adapter checks the stored path
// against the Release file and reads the index.
func TestRestoreAfterRestart(t *testing.T) {
	f, l, now := newFake(), newMemLog(), time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	c := []byte("deb")
	gz := archive(f, deb{"demo", "1", "pool/demo.deb", sum(c)})
	before := adapterWithLog(t, l, &now)
	ctx, cancel := context.WithCancel(context.Background())
	byHash := "dists/trixie/main/binary-amd64/by-hash/SHA256/" + sum(packagesText(deb{"demo", "1", "pool/demo.deb",
		sum(c)}))
	for _, p := range []string{gz, gz, byHash} {
		if _, err := before.Metadata(ctx, f, fileReq(IndexPackage, p)); err != nil {
			t.Fatal(err)
		}
	}
	cancel()
	if l.writes != 1 || !l.ctxLive || l.paths["m https://m.example/"][0] != gz {
		t.Fatalf("the log has %d writes, live %v: %q", l.writes, l.ctxLive, l.paths)
	}
	after := adapterWithLog(t, l, &now)
	md, err := after.Metadata(context.Background(), f, fileReq("", "pool/demo.deb"))
	if v, _ := one(t, md); err != nil || v.Package != "demo" {
		t.Fatalf("after the restart: %+v, %v", md, err)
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
// index is still blocked.
func TestRestoreUnlisted(t *testing.T) {
	f, l, now := newFake(), newMemLog(), time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	archive(f)
	l.Record(context.Background(), "m", "https://m.example/", "dists/old/main/binary-amd64/",
		"dists/old/main/binary-amd64/Packages.gz")
	l.Record(context.Background(), "m", "https://m.example/", "dists/trixie/", "dists/trixie/Contents-amd64.gz")
	l.Record(context.Background(), "m", "https://m.example/", "", "../evil")
	a := adapterWithLog(t, l, &now)
	for range 3 {
		wantUnlisted(t, a, f, fileReq("", "pool/demo.deb"))
	}
	if n := f.count("dists/old/InRelease"); n != 1 {
		t.Errorf("the Release file of a stored path was read %d times, want 1", n)
	}
	now = now.Add(absentTTL)
	wantUnlisted(t, a, f, fileReq("", "pool/demo.deb"))
	if n := f.count("dists/old/InRelease"); n != 2 {
		t.Errorf("after absentTTL the Release file was read %d times in all, want 2", n)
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
			f.fail("dists/trixie/main/binary-amd64/InRelease", ecosystem.Errorf(ecosystem.CodeUpstreamUnavailable, "x"))
		}, ecosystem.CodeUpstreamUnavailable},
		{"index unreadable", func(f *fake) {
			f.fail("dists/trixie/main/binary-amd64/Packages.gz", ecosystem.Errorf(ecosystem.CodeSizeLimit, "x"))
		}, ecosystem.CodeSizeLimit},
	} {
		f, l := newFake(), newMemLog()
		gz := archive(f)
		l.Record(ctx, "m", "https://m.example/", "dists/trixie/main/binary-amd64/", gz)
		tt.setup(f)
		_, err := adapterWithLog(t, l, &now).Metadata(ctx, f, fileReq("", "pool/x.deb"))
		wantCode(t, err, tt.code)
	}
}
