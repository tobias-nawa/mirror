// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package apt

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// With Acquire-By-Hash the adapter reads the index at its by-hash location, which keeps its content when the
// upstream publishes a new index under the plain name.
func TestPackageFileReadsByHash(t *testing.T) {
	a, f, ctx := testAdapter(t), newFake(), context.Background()
	c := []byte("deb")
	gz := archive(f, deb{"demo", "1", "pool/demo.deb", sum(c)})
	if _, err := a.Metadata(ctx, f, fileReq(IndexPackage, gz)); err != nil {
		t.Fatal(err)
	}
	f.set(gz, packagesText(deb{"next", "2", "pool/next.deb", sum(c)}))
	md, err := a.Metadata(ctx, f, fileReq("", "pool/demo.deb"))
	if v, _ := one(t, md); err != nil || v.Package != "demo" || f.count(gz) != 0 {
		t.Errorf("%+v, %v, plain name read %d times", md, err, f.count(gz))
	}
}

// Without Acquire-By-Hash, an index that no longer matches its Release file makes the adapter read the Release file
// again and the index it lists now.
func TestPackageFileRereadsRelease(t *testing.T) {
	a, f, ctx := testAdapter(t), newFake(), context.Background()
	c := []byte("deb")
	gz := archiveWith(f, "", deb{"demo", "1", "pool/demo.deb", sum(c)})
	if _, err := a.Metadata(ctx, f, fileReq(IndexPackage, gz)); err != nil {
		t.Fatal(err)
	}
	archiveWith(f, "", deb{"demo", "1", "pool/demo.deb", sum(c)}, deb{"next", "2", "pool/next.deb", sum(c)})
	md, err := a.Metadata(ctx, f, fileReq("", "pool/next.deb"))
	if v, _ := one(t, md); err != nil || v.Package != "next" {
		t.Errorf("after the upstream changed: %+v, %v", md, err)
	}
	if n := f.count("dists/trixie/InRelease"); n != 2 {
		t.Errorf("InRelease fetched %d times, want 2", n)
	}
}

// An index that does not match its Release file, also after the Release file was read again, is refused for minIdle
// without a new read, whatever file a client asks for.
func TestPackageFileMismatch(t *testing.T) {
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	f, ctx := newFake(), context.Background()
	a := adapterWithLog(t, nil, &now)
	gz := archiveWith(f, "", deb{"demo", "1", "pool/demo.deb", sum([]byte("x"))})
	if _, err := a.Metadata(ctx, f, fileReq(IndexPackage, gz)); err != nil {
		t.Fatal(err)
	}
	f.set(gz, []byte("Package: other\n"))
	for _, p := range []string{"pool/demo.deb", "pool/made-up.deb", "pool/other.deb"} {
		_, err := a.Metadata(ctx, f, fileReq("", p))
		wantCode(t, err, ecosystem.CodeUpstreamUnavailable)
	}
	if n := f.count(gz); n != 1 {
		t.Errorf("the index was read %d times, want 1", n)
	}
	now = now.Add(minIdle)
	archiveWith(f, "", deb{"demo", "1", "pool/demo.deb", sum([]byte("x"))})
	md, err := a.Metadata(ctx, f, fileReq("", "pool/demo.deb"))
	if v, _ := one(t, md); err != nil || v.Package != "demo" {
		t.Errorf("after minIdle: %+v, %v", md, err)
	}
}

// A package whose index folder the adapter does not hold is found in the indexes that a known Release file lists for
// its component and architecture; a package of the architecture all also in the folders of every architecture.
func TestPackageFileDiscovers(t *testing.T) {
	a, f, ctx := testAdapter(t), newFake(), context.Background()
	c := []byte("deb")
	amd := packagesText(deb{"tool", "1", "pool/main/t/tool/tool_1_all.deb", sum(c)})
	arm := packagesText(deb{"demo", "1", "pool/main/d/demo/demo_1_arm64.deb", sum(c)})
	f.set(amd64+"Packages.gz", amd)
	f.set("dists/trixie/main/binary-arm64/Packages.gz", arm)
	f.set("dists/trixie/InRelease", releaseText("", file{"main/binary-amd64/Packages", amd},
		file{"main/binary-amd64/Packages.gz", amd}, file{"main/binary-arm64/Packages", arm},
		file{"main/binary-arm64/Packages.gz", arm}))
	if _, err := a.Metadata(ctx, f, fileReq(IndexPackage, "dists/trixie/main/binary-arm64/Packages.gz")); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"pool/main/d/demo/demo_1_arm64.deb", "pool/main/t/tool/tool_1_all.deb"} {
		md, err := a.Metadata(ctx, f, fileReq("", p))
		if v, _ := one(t, md); err != nil || v.Package == IndexPackage {
			t.Errorf("%s: %+v, %v", p, md, err)
		}
	}
	reads := f.reads("dists/trixie/main/")
	for _, p := range []string{"pool/main/x/x/x_1_amd64.deb", "pool/main/x/x/x_1_all.deb", "pool/x/x_1.deb",
		"pool/contrib/x/x_1_amd64.deb"} {
		wantUnlisted(t, a, f, fileReq("", p))
	}
	if n := f.reads("dists/trixie/main/"); n != reads {
		t.Errorf("packages of no index read %d indexes", n-reads)
	}
}

// Beyond the limit, the folders that never served a package go first, oldest first, then the one that served one
// least recently; the folder added last stays.
func TestStateEviction(t *testing.T) {
	s := newState(3)
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	ref := indexRef{path: "p", sum: "s", listed: "l"}
	steps := []struct {
		dir  string
		used bool
		want string
	}{
		{"u1", true, "u1"}, {"n1", false, "u1 n1"}, {"n2", false, "u1 n2 n1"}, {"n3", false, "u1 n3 n2"},
		{"u2", true, "u2 u1 n3"}, {"u3", true, "u3 u2 u1"}, {"n4", false, "u3 u2 n4"}, {"n5", false, "u3 u2 n5"},
	}
	for _, st := range steps {
		s.add("k", st.dir, ref)
		if st.used {
			if _, write := s.markUsed("k", st.dir, now); !write {
				t.Errorf("%s: the first use is not written", st.dir)
			}
		}
		var got []string
		for _, f := range s.folders("k") {
			got = append(got, f.dir)
		}
		if g := strings.Join(got, " "); g != st.want {
			t.Fatalf("after %s: %s, want %s", st.dir, g, st.want)
		}
	}
	if _, write := s.markUsed("k", "u3", now.Add(usedWriteEvery/2)); write {
		t.Error("a second use within usedWriteEvery is written")
	}
	if _, write := s.markUsed("k", "gone", now); write {
		t.Error("a folder the state does not hold is written")
	}
	s.setMax(0)
	if s.maxFolders != 3 {
		t.Errorf("setMax(0) changed the limit to %d", s.maxFolders)
	}
}

func TestComponentOf(t *testing.T) {
	rel := release{entries: map[string]entry{"main/binary-amd64/Packages": {}, "main/binary-arm64/Packages": {},
		"main/binary-all/Packages": {}, "main/debian-installer/binary-amd64/Packages": {},
		"main/binary-amd64/Packages.gz": {}, "main/binary-x/y/Packages": {}}}
	tests := []struct {
		path, comp, arch, folders string
		rel                       []int // relevance of amd64, arm64, all, and contrib
	}{
		{"pool/main/a/apt/apt_3.0_amd64.deb", "main", "amd64", "main/binary-amd64/", []int{2, 1, 1, 0}},
		{"pool/main/t/tool/tool_1_all.deb", "main", "all",
			"main/binary-all/ main/binary-amd64/ main/binary-arm64/", []int{2, 2, 2, 0}},
		{"pool/main/d/di/di_1_amd64.udeb", "main", "amd64", "main/debian-installer/binary-amd64/",
			[]int{2, 1, 1, 0}},
		{"pool/main/x/x_1_mips.deb", "main", "mips", "", []int{1, 1, 1, 0}},
		{"pool/main/x/x.deb", "", "", "", []int{0, 0, 0, 0}},
		{"pool/main/x/x_.deb", "", "", "", []int{0, 0, 0, 0}},
		{"other/main/x/x_1_amd64.deb", "", "", "", []int{0, 0, 0, 0}},
	}
	dirs := []string{"dists/s/main/binary-amd64/", "dists/s/main/binary-arm64/", "dists/s/main/binary-all/",
		"dists/s/contrib/binary-amd64/"}
	for _, tt := range tests {
		comp, arch := componentOf(tt.path)
		if comp != tt.comp || arch != tt.arch {
			t.Errorf("componentOf(%q) = %q, %q", tt.path, comp, arch)
		}
		if comp != "" {
			if got := strings.Join(folderNames(rel, comp, arch, tt.path), " "); got != tt.folders {
				t.Errorf("folderNames(%q) = %q, want %q", tt.path, got, tt.folders)
			}
		}
		for i, d := range dirs {
			if got := relevance(d, tt.path); got != tt.rel[i] {
				t.Errorf("relevance(%q, %q) = %d, want %d", d, tt.path, got, tt.rel[i])
			}
		}
	}
}

// The tables of the state stay bounded: a new scope beyond maxScopes, a miss beyond maxAbsent, and a checked
// folder beyond four times the folder limit clear their table first.
func TestStateBounds(t *testing.T) {
	s := newState(1)
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	ref := indexRef{path: "p", sum: "s", listed: "l"}
	for i := range maxScopes + 1 {
		s.add(itoa(i), "d", ref)
	}
	if len(s.scopes) != 1 {
		t.Errorf("%d scopes, want 1", len(s.scopes))
	}
	for i := range 5 {
		if run, _, _ := s.beginRestore("k", itoa(i), now); !run {
			t.Fatal("a restore did not start")
		}
		s.endRestore("k", itoa(i), tried{until: now.Add(time.Minute)})
	}
	if n := len(s.scopes["k"].tried); n != 1 {
		t.Errorf("%d checked folders, want 1", n)
	}
	m := newMissing(time.Minute)
	for i := range maxAbsent + 1 {
		m.miss(itoa(i), now)
	}
	if len(m.until) != 1 || !m.has(itoa(maxAbsent), now) || m.has(itoa(maxAbsent), now.Add(time.Minute)) {
		t.Errorf("%d misses", len(m.until))
	}
}

// When the index does not match and the Release file read again fails, lists the index no more, or lists a new
// index that does not match either, the package gets an error.
func TestPackageFileMismatchErrors(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name  string
		after func(f *fake)
	}{
		{"Release unreachable", func(f *fake) {
			f.fail("dists/trixie/InRelease", ecosystem.Errorf(ecosystem.CodeUpstreamUnavailable, "x"))
		}},
		{"index gone", func(f *fake) { f.set("dists/trixie/InRelease", releaseText("", file{"other", nil})) }},
		{"new index differs too", func(f *fake) {
			text := packagesText(deb{"demo", "2", "pool/demo.deb", sum(nil)})
			f.set("dists/trixie/InRelease", releaseText("", file{"main/binary-amd64/Packages", text},
				file{"main/binary-amd64/Packages.gz", text}))
		}},
	}
	for _, tt := range tests {
		a, f := testAdapter(t), newFake()
		gz := archiveWith(f, "", deb{"demo", "1", "pool/demo.deb", sum(nil)})
		if _, err := a.Metadata(ctx, f, fileReq(IndexPackage, gz)); err != nil {
			t.Fatal(err)
		}
		f.set(gz, []byte("Package: other\n"))
		tt.after(f)
		_, err := a.Metadata(ctx, f, fileReq("", "pool/demo.deb"))
		wantCode(t, err, ecosystem.CodeUpstreamUnavailable)
	}
}

// A request that waits for the restore of another request ends when its own context ends.
func TestRestoreWaitCanceled(t *testing.T) {
	f, l, now := newFake(), newMemLog(), time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	archive(f)
	l.add(amd64, listedPath)
	a := adapterWithLog(t, l, &now)
	g := &gate{fake: f, path: "./dists/trixie/InRelease", entered: make(chan struct{}), release: make(chan struct{})}
	defer close(g.release)
	go a.Metadata(context.Background(), g, fileReq("", "pool/demo.deb"))
	<-g.entered
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := a.Metadata(ctx, g, fileReq("", "pool/demo.deb")); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
}

// archs stores a suite with an index for each of n architectures of main, the last of them naming the package p,
// and returns the folders.
func archs(f *fake, n int, p deb) []string {
	var files []file
	var dirs []string
	for i := range n {
		sub := "main/binary-a" + itoa(i) + "/"
		text := []byte("Package: n" + itoa(i) + "\n")
		if i == n-1 {
			text = packagesText(p)
		}
		f.set("dists/trixie/"+sub+"Packages.gz", text)
		files = append(files, file{sub + "Packages", text}, file{sub + "Packages.gz", text})
		dirs = append(dirs, "dists/trixie/"+sub)
	}
	f.set("dists/trixie/InRelease", releaseText("", files...))
	return dirs
}

// A request for a made-up name adds no folder: the indexes it reads to look for the name do not push out the
// folders that clients fetched.
func TestDiscoveredAddsNoFolderOnMiss(t *testing.T) {
	a, f, ctx := testAdapter(t), newFake(), context.Background()
	dirs := archs(f, 3, deb{"demo", "1", "pool/main/d/demo/demo_1_a2.deb", sum(nil)})
	a.SetMaxIndexPaths(2)
	if _, err := a.Metadata(ctx, f, fileReq(IndexPackage, dirs[0]+"Packages.gz")); err != nil {
		t.Fatal(err)
	}
	wantUnlisted(t, a, f, fileReq("", "pool/main/x/x/x_1_all.deb"))
	key := scope{mirror: "m", upstream: "https://m.example/"}.key()
	if got := a.state.folders(key); len(got) != 1 || got[0].dir != dirs[0] {
		t.Errorf("folders after a made-up name: %+v", got)
	}
	md, err := a.Metadata(ctx, f, fileReq("", "pool/main/d/demo/demo_1_a2.deb"))
	if v, _ := one(t, md); err != nil || v.Package != "demo" || !a.state.has(key, dirs[2]) {
		t.Errorf("a package found by discovery: %+v, %v, folder held %v", md, err, a.state.has(key, dirs[2]))
	}
}

// The index reads that package requests of a mirror start are bounded to readsPerMinute with a burst of
// readBurst; past that a miss is refused without a read.
func TestPackageFileReadRate(t *testing.T) {
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	f, ctx := newFake(), context.Background()
	a := adapterWithLog(t, nil, &now)
	archs(f, 8, deb{"demo", "1", "pool/demo.deb", sum(nil)})
	if _, err := a.Metadata(ctx, f, fileReq(IndexPackage, "dists/trixie/main/binary-a0/Packages.gz")); err != nil {
		t.Fatal(err)
	}
	reads := func() int { return f.reads("dists/trixie/main/") }
	for i, want := range []int{readBurst, readBurst} {
		_, err := a.Metadata(ctx, f, fileReq("", "pool/main/x/x/x"+itoa(i)+"_1_all.deb"))
		wantCode(t, err, ecosystem.CodeUpstreamUnavailable)
		if reads() != want {
			t.Fatalf("request %d: %d reads, want %d", i, reads(), want)
		}
	}
	now = now.Add(time.Minute / readsPerMinute)
	_, err := a.Metadata(ctx, f, fileReq("", "pool/main/x/x/y_1_all.deb"))
	wantCode(t, err, ecosystem.CodeUpstreamUnavailable)
	if reads() != readBurst+1 {
		t.Errorf("after one refill: %d reads, want %d", reads(), readBurst+1)
	}
	if !errors.Is(err, errReadRate) {
		t.Errorf("err = %v, want the read rate", err)
	}
}
