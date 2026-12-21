// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

var (
	sumA = strings.Repeat("a", 64)
	sumB = strings.Repeat("b", 64)
	sumC = strings.Repeat("c", 64)
	sumD = strings.Repeat("d", 64)
)

func record(pkg, version, file, sum string, seen int) HashRecord {
	r := HashRecord{HashKey: HashKey{Type: "npm", Package: pkg, Version: version, File: file}, Size: 10,
		FirstSeen: time.UnixMicro(int64(seen)).UTC(), Source: FromUpstream}
	copy(r.SHA256[:], mustHex(sum))
	return r
}

func mustHex(s string) []byte {
	out := make([]byte, len(s)/2)
	for i := range out {
		var b byte
		_, _ = fmt.Sscanf(s[2*i:2*i+2], "%02x", &b)
		out[i] = b
	}
	return out
}

// cacheStore holds two packages with files, blobs a and b present and c absent, uses of npm-main and npm-other,
// a pin of left-pad on npm-main, and blob d with no use.
func cacheStore(t *testing.T) *Store {
	t.Helper()
	s := newStore(t)
	err := write(s, func(ctx context.Context, a *Agreed) error {
		for _, r := range []HashRecord{record("left-pad", "1.3.0", "left-pad-1.3.0.tgz", sumA, 5),
			record("left-pad", "1.3.1", "left-pad-1.3.1.tgz", sumB, 9), record("vite", "1.0.0", "vite.tgz", sumC, 3)} {
			if err := a.PutHashRecord(ctx, r); err != nil {
				return err
			}
		}
		err := a.PutPublishTime(ctx, PublishTime{PublishKey: PublishKey{Type: "npm", Package: "axios",
			Version: "1.0.0"}, Published: time.UnixMicro(1).UTC(), FirstSeen: time.UnixMicro(20).UTC()})
		if err == nil {
			err = a.PutVersionSight(ctx, VersionSight{Type: "npm", Package: "left-pad", Version: "2.0.0",
				FirstSeen: time.UnixMicro(30).UTC()})
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	exec(t, s, "INSERT INTO blobs VALUES ('"+sumA+"', 100, 'present', 1), ('"+sumB+"', 300, 'present', 2), ('"+
		sumC+"', 50, 'absent', 3), ('"+sumD+"', 7, 'present', 4)",
		"INSERT INTO blob_uses VALUES ('npm-main', '"+sumA+"', 1, 40), ('npm-main', '"+sumB+"', 1, 10), "+
			"('npm-other', '"+sumA+"', 1, 0), ('npm-main', '"+sumC+"', 1, 0)",
		"INSERT INTO pins (mirror, type, package, version, pinned_by, pinned_at) VALUES ('npm-main', 'npm', "+
			"'left-pad', '1.3.0', 'alice', 1)")
	return s
}

func TestPackages(t *testing.T) {
	s := cacheStore(t)
	ctx := context.Background()
	got, err := s.Packages(ctx, "npm", "vite", "left-pad", "gone")
	want := []StoredPackage{{"left-pad", time.UnixMicro(30).UTC()}, {"vite", time.UnixMicro(3).UTC()}}
	if err != nil || fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("Packages = %v, %v; want %v", got, err, want)
	}
	if got, err := s.Packages(ctx, "npm"); err != nil || len(got) != 0 {
		t.Errorf("no names: %v, %v", got, err)
	}
}

// TestMirrorPackages: a mirror lists the packages whose files it uses, not every package of its type, and the
// database pages the list by name or by time.
func TestMirrorPackages(t *testing.T) {
	s := cacheStore(t)
	ctx := context.Background()
	list := func(q PackageQuery) string {
		t.Helper()
		got, err := s.MirrorPackages(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, p := range got {
			names = append(names, fmt.Sprintf("%s@%d", p.Name, p.LastSeen.UnixMicro()))
		}
		return strings.Join(names, " ")
	}
	main := PackageQuery{Mirror: "npm-main", Type: "npm", Limit: 9}
	first, _ := s.MirrorPackages(ctx, PackageQuery{Mirror: "npm-main", Type: "npm", Limit: 1})
	for name, c := range map[string]struct {
		q    PackageQuery
		want string
	}{
		"by name":        {main, "left-pad@30 vite@3"},
		"other mirror":   {PackageQuery{Mirror: "npm-other", Type: "npm", Limit: 9}, "left-pad@30"},
		"other type":     {PackageQuery{Mirror: "npm-main", Type: "pypi", Limit: 9}, ""},
		"prefix":         {PackageQuery{Mirror: "npm-main", Type: "npm", Prefix: "vi", Limit: 9}, "vite@3"},
		"name down":      {PackageQuery{Mirror: "npm-main", Type: "npm", Desc: true, Limit: 9}, "vite@3 left-pad@30"},
		"by time":        {PackageQuery{Mirror: "npm-main", Type: "npm", ByFetched: true, Limit: 9}, "vite@3 left-pad@30"},
		"after by name":  {PackageQuery{Mirror: "npm-main", Type: "npm", AfterID: first[0].ID, Limit: 9}, "vite@3"},
		"after by time":  {PackageQuery{Mirror: "npm-main", Type: "npm", ByFetched: true, AfterKey: 3, AfterID: 3, Limit: 9}, "left-pad@30"},
		"unknown cursor": {PackageQuery{Mirror: "npm-main", Type: "npm", AfterID: 999, Limit: 9}, ""},
	} {
		if got := list(c.q); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func TestPackageVersions(t *testing.T) {
	s := cacheStore(t)
	ctx := context.Background()
	sights, err := s.VersionSights(ctx, "npm", "left-pad")
	if err != nil || len(sights) != 1 || sights[0].Version != "2.0.0" {
		t.Errorf("VersionSights = %v, %v", sights, err)
	}
	recs, err := s.PackageHashRecords(ctx, "npm", "left-pad")
	if err != nil || len(recs) != 2 || recs[1].Version != "1.3.1" || recs[1].SHA256[0] != 0xbb {
		t.Errorf("PackageHashRecords = %v, %v", recs, err)
	}
}

func TestFileStates(t *testing.T) {
	s := cacheStore(t)
	ctx := context.Background()
	states, err := s.FileStates(ctx, "npm-main", []string{sumA, sumC, sumD})
	if err != nil || len(states) != 1 || !states[sumA].Cached || states[sumA].Quarantined {
		t.Errorf("FileStates = %v, %v", states, err)
	}
	if err := s.PutQuarantineFile(ctx, QuarantineFile{SHA256: sumD, Cause: CauseMalware,
		MovedAt: time.UnixMicro(5)}); err != nil {
		t.Fatal(err)
	}
	if states, err := s.FileStates(ctx, "npm-main", []string{sumD}); err != nil || !states[sumD].Quarantined {
		t.Errorf("a file in quarantine: %v, %v", states, err)
	}
	if states, err := s.FileStates(ctx, "npm-main", nil); err != nil || len(states) != 0 {
		t.Errorf("no files: %v, %v", states, err)
	}
}

func TestBlobs(t *testing.T) {
	s := cacheStore(t)
	ctx := context.Background()
	yes, no := true, false
	cases := []struct {
		name string
		q    BlobQuery
		want string
	}{
		{"by size", BlobQuery{Desc: true, Limit: 9}, "b a d"},
		{"by size up", BlobQuery{Limit: 2}, "d a"},
		{"after", BlobQuery{AfterKey: 100, AfterID: sumA, Limit: 9}, "b"},
		{"by serve", BlobQuery{ByServed: true, Desc: true, Limit: 9}, "a b d"},
		{"of a mirror", BlobQuery{Mirror: "npm-other", Limit: 9}, "a"},
		{"of a package", BlobQuery{Package: "left-pad", Limit: 9}, "a b"},
		{"pinned", BlobQuery{Pinned: &yes, Limit: 9}, "a"},
		{"not pinned", BlobQuery{Pinned: &no, Limit: 9}, "d b"},
	}
	for _, c := range cases {
		got, err := s.Blobs(ctx, c.q)
		var names []string
		for _, b := range got {
			names = append(names, b.SHA256[:1])
		}
		if err != nil || strings.Join(names, " ") != c.want {
			t.Errorf("%s: %v, %v; want %s", c.name, names, err, c.want)
		}
	}
	a, err := s.BlobOf(ctx, sumA)
	if err != nil || a.Uses != 2 || !a.Pinned || a.LastServed != time.UnixMicro(40).UTC() || a.Size != 100 {
		t.Errorf("BlobOf = %+v, %v", a, err)
	}
	if d, err := s.BlobOf(ctx, sumD); err != nil || !d.LastServed.IsZero() || d.Uses != 0 {
		t.Errorf("an unused blob: %+v, %v", d, err)
	}
	if _, err := s.BlobOf(ctx, strings.Repeat("e", 64)); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unknown blob: %v", err)
	}
}

func TestBlobUses(t *testing.T) {
	s := cacheStore(t)
	ctx := context.Background()
	got, err := s.BlobUses(ctx, BlobUseQuery{SHA256: sumA, Limit: 9})
	if err != nil || len(got) != 2 || got[0].Mirror != "npm-main" || !got[0].Pinned || got[1].Pinned ||
		got[0].File != "left-pad-1.3.0.tgz" || got[1].Mirror != "npm-other" {
		t.Fatalf("BlobUses = %+v, %v", got, err)
	}
	next, err := s.BlobUses(ctx, BlobUseQuery{SHA256: sumA, AfterMirror: got[0].Mirror, AfterID: got[0].ID, Limit: 9})
	if err != nil || len(next) != 1 || next[0].Mirror != "npm-other" {
		t.Errorf("the page after the first use: %+v, %v", next, err)
	}
	if one, err := s.BlobUses(ctx, BlobUseQuery{SHA256: sumA, Limit: 1}); err != nil || len(one) != 1 {
		t.Errorf("a page of one: %+v, %v", one, err)
	}
}

func TestCacheUses(t *testing.T) {
	s := cacheStore(t)
	ctx := context.Background()
	if err := s.PutQuarantineFile(ctx, QuarantineFile{SHA256: sumC, Cause: CauseBlobDamaged, Expected: sumB,
		MovedAt: time.UnixMicro(5)}); err != nil {
		t.Fatal(err)
	}
	all, per, q, err := s.CacheSizes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if all != (CacheSize{Bytes: 407, Blobs: 3, PinnedBytes: 100}) || q != (QuarantineUse{Files: 1, Bytes: 300}) {
		t.Errorf("CacheSizes = %+v, %+v", all, q)
	}
	want := []CacheSize{{"npm-main", 400, 2, 100}, {"npm-other", 100, 1, 0}}
	if fmt.Sprint(per) != fmt.Sprint(want) {
		t.Errorf("per mirror %v; want %v", per, want)
	}
}

// quarantineStore is cacheStore with a mark for sumA and a damaged file sumC in quarantine, whose second entry
// changes nothing.
func quarantineStore(t *testing.T) *Store {
	t.Helper()
	s := cacheStore(t)
	ctx := context.Background()
	mark := QuarantineMark{Type: "npm", Package: "left-pad", Version: "1.3.0", Report: "MAL-1",
		MarkedAt: time.UnixMicro(7)}
	copy(mark.SHA256[:], mustHex(sumA))
	if err := write(s, func(ctx context.Context, a *Agreed) error { _, err := a.PutQuarantineMark(ctx, mark); return err }); err != nil {
		t.Fatal(err)
	}
	if err := s.PutQuarantineFile(ctx, QuarantineFile{SHA256: sumC, Cause: CauseBlobDamaged, Expected: sumB,
		MovedAt: time.UnixMicro(8)}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutQuarantineFile(ctx, QuarantineFile{SHA256: sumC, Cause: CauseMalware,
		MovedAt: time.UnixMicro(9)}); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestQuarantined(t *testing.T) {
	s := quarantineStore(t)
	ctx := context.Background()
	got, err := s.QuarantinedFiles(ctx)
	if err != nil || len(got) != 2 {
		t.Fatalf("QuarantinedFiles = %+v, %v", got, err)
	}
	if a := got[0]; a.Cause != CauseMalware || a.Mark.Report != "MAL-1" || a.Size != 100 ||
		fmt.Sprint(a.Mirrors) != "[npm-main npm-other]" || !a.MovedAt.Equal(time.UnixMicro(7)) {
		t.Errorf("the marked file: %+v", a)
	}
	if c := got[1]; c.Cause != CauseBlobDamaged || c.Expected != sumB || c.Size != 300 || c.Mark.Type != "" ||
		fmt.Sprint(c.Mirrors) != "[npm-main]" {
		t.Errorf("the damaged file: %+v", c)
	}
	if f, err := s.QuarantinedFile(ctx, sumC); err != nil || f.Expected != sumB {
		t.Errorf("QuarantinedFile = %+v, %v", f, err)
	}
}

func TestRemoveQuarantined(t *testing.T) {
	s := quarantineStore(t)
	ctx := context.Background()
	defer func(n int) { maxQuarantined = n }(maxQuarantined)
	maxQuarantined = 1
	if _, err := s.QuarantinedFiles(ctx); !errors.Is(err, ErrTooMany) {
		t.Errorf("too many files: %v", err)
	}
	if err := write(s, func(ctx context.Context, a *Agreed) error { return a.RemoveQuarantined(ctx, sumA) }); err != nil {
		t.Fatal(err)
	}
	if _, err := s.QuarantinedFile(ctx, sumA); !errors.Is(err, ErrNotFound) {
		t.Errorf("a removed file: %v", err)
	}
	if err := write(s, func(ctx context.Context, a *Agreed) error { return a.RemoveQuarantined(ctx, sumA) }); !errors.Is(err, ErrNotFound) {
		t.Errorf("remove twice: %v", err)
	}
	if f, err := s.QuarantinedFile(ctx, sumC); err != nil || f.Expected != sumB {
		t.Errorf("QuarantinedFile after a removal = %+v, %v", f, err)
	}
}

// TestCacheReadsFail: each read reports a database that fails.
func TestCacheReadsFail(t *testing.T) {
	s := cacheStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	reads := map[string]func() error{
		"Packages":           func() error { _, err := s.Packages(ctx, "npm", "x"); return err },
		"MirrorPackages":     func() error { _, err := s.MirrorPackages(ctx, PackageQuery{Limit: 1}); return err },
		"QuarantinedPage":    func() error { _, err := s.QuarantinedPage(ctx, QuarantineQuery{Limit: 1}); return err },
		"VersionSights":      func() error { _, err := s.VersionSights(ctx, "npm", "x"); return err },
		"PackageHashRecords": func() error { _, err := s.PackageHashRecords(ctx, "npm", "x"); return err },
		"FileStates":         func() error { _, err := s.FileStates(ctx, "m", []string{sumA}); return err },
		"Blobs":              func() error { _, err := s.Blobs(ctx, BlobQuery{Limit: 1}); return err },
		"BlobOf":             func() error { _, err := s.BlobOf(ctx, sumA); return err },
		"BlobUses":           func() error { _, err := s.BlobUses(ctx, BlobUseQuery{SHA256: sumA, Limit: 1}); return err },
		"CacheSizes":         func() error { _, _, _, err := s.CacheSizes(ctx); return err },
		"mirrorUses":         func() error { _, err := s.mirrorUses(ctx); return err },
		"QuarantinedFiles":   func() error { _, err := s.QuarantinedFiles(ctx); return err },
		"quarantineMirrors": func() error {
			return quarantineMirrors(ctx, s.db, []Quarantined{{QuarantineFile: QuarantineFile{SHA256: sumA}}})
		},
		"MalwareReleases": func() error { _, err := s.MalwareReleases(ctx, ""); return err },
		"MalwareRelease":  func() error { _, err := s.MalwareRelease(ctx, 1); return err },
	}
	for name, read := range reads {
		if err := read(); err == nil {
			t.Errorf("%s: no error with a canceled context", name)
		}
	}
	for n := range 3 {
		if err := s.WriteAgreed(newFaultCtx(n), func(a *Agreed) error { return a.RemoveQuarantined(newFaultCtx(n), sumA) }); err == nil {
			t.Errorf("RemoveQuarantined with a fault at %d: no error", n)
		}
	}
}

var releasedAt = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

func sampleRelease(version string) MalwareRelease {
	return MalwareRelease{Mirror: "npm-main", Type: "npm", Package: "evil", Version: version, Owner: "security",
		Reason: "false positive", Expires: releasedAt.Add(24 * time.Hour), ReleasedBy: "user:1",
		ReleasedAt: releasedAt, Reports: []string{"MAL-1", "MAL-2"}}
}

// checkReleaseRemoved checks that the release id is gone and cannot be removed again.
func checkReleaseRemoved(t *testing.T, s *Store, id int64) {
	t.Helper()
	ctx := context.Background()
	if _, err := s.MalwareRelease(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Errorf("a removed release: %v", err)
	}
	if list, err := s.MalwareReleases(ctx, "other"); err != nil || len(list) != 0 {
		t.Errorf("releases of another mirror: %v, %v", list, err)
	}
	if err := write(s, func(ctx context.Context, a *Agreed) error {
		return a.RemoveMalwareRelease(ctx, id)
	}); !errors.Is(err, ErrNotFound) {
		t.Errorf("remove twice: %v", err)
	}
}

func TestMalwareReleases(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	before := s.EntryChanges()
	var first, second MalwareRelease
	err := write(s, func(ctx context.Context, a *Agreed) (err error) {
		if first, err = a.AddMalwareRelease(ctx, sampleRelease("1.0.0")); err != nil {
			return err
		}
		second, err = a.AddMalwareRelease(ctx, sampleRelease("1.0.1"))
		return err
	})
	if err != nil || s.EntryChanges() != before+2 {
		t.Fatalf("add: %v, count %d", err, s.EntryChanges())
	}
	if got, err := s.MalwareRelease(ctx, first.ID); err != nil || !reflect.DeepEqual(got, first) {
		t.Errorf("MalwareRelease = %+v, %v; want %+v", got, err, first)
	}
	err = write(s, func(ctx context.Context, a *Agreed) error {
		if got, err := a.MalwareRelease(ctx, second.ID); err != nil || !reflect.DeepEqual(got, second) {
			t.Errorf("in a transaction: %+v, %v", got, err)
		}
		if list, err := a.MalwareReleases(ctx, "npm-main"); err != nil || len(list) != 2 {
			t.Errorf("in a transaction: %v, %v", list, err)
		}
		return a.RemoveMalwareRelease(ctx, first.ID)
	})
	if err != nil {
		t.Fatal(err)
	}
	checkReleaseRemoved(t, s, first.ID)
	var third MalwareRelease
	if err := write(s, func(ctx context.Context, a *Agreed) (err error) {
		third, err = a.AddMalwareRelease(ctx, sampleRelease("1.0.0"))
		return err
	}); err != nil || third.ID <= second.ID {
		t.Errorf("a new release got id %d after %d: %v", third.ID, second.ID, err)
	}
}

func TestMalwareReleaseRefusals(t *testing.T) {
	s := newStore(t)
	cases := map[string]func(*MalwareRelease){
		"no owner":     func(r *MalwareRelease) { r.Owner = "" },
		"no actor":     func(r *MalwareRelease) { r.ReleasedBy = "" },
		"ends at once": func(r *MalwareRelease) { r.Expires = r.ReleasedAt },
		"year 10000":   func(r *MalwareRelease) { r.Expires = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) },
		"made in 0":    func(r *MalwareRelease) { r.ReleasedAt = time.Time{}.Add(-time.Hour) },
		"prefix":       func(r *MalwareRelease) { r.Package = "evil*" },
		"no reports":   func(r *MalwareRelease) { r.Reports = nil },
		"101 reports":  func(r *MalwareRelease) { r.Reports = make([]string, MaxReleaseReports+1) },
		"empty id":     func(r *MalwareRelease) { r.Reports = []string{""} },
		"long id":      func(r *MalwareRelease) { r.Reports = []string{strings.Repeat("M", 65)} },
	}
	for name, change := range cases {
		r := sampleRelease("1.0.0")
		change(&r)
		if err := write(s, func(ctx context.Context, a *Agreed) error {
			_, err := a.AddMalwareRelease(ctx, r)
			return err
		}); err == nil {
			t.Errorf("%s: stored", name)
		}
	}
}

func TestPutBlob(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	at := time.UnixMicro(5)
	if err := s.PutBlob(ctx, sumA, 10, at); err != nil {
		t.Fatal(err)
	}
	if err := s.PutBlobUse(ctx, "npm-main", sumA, at, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutBlobUse(ctx, "npm-main", sumA, at, time.UnixMicro(9)); err != nil {
		t.Fatal(err)
	}
	if err := s.PutBlobUse(ctx, "npm-main", sumA, at, time.UnixMicro(7)); err != nil {
		t.Fatal(err)
	}
	b, err := s.BlobOf(ctx, sumA)
	if err != nil || b.Size != 10 || !b.LastServed.Equal(time.UnixMicro(9)) {
		t.Errorf("BlobOf = %+v, %v", b, err)
	}
	year10k := time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	for name, err := range map[string]error{
		"blob in 10000":  s.PutBlob(ctx, sumB, 1, year10k),
		"bad name":       s.PutBlob(ctx, "x", 1, at),
		"serve in 10000": s.PutBlobUse(ctx, "m", sumA, at, year10k),
		"use in 10000":   s.PutBlobUse(ctx, "m", sumA, year10k, time.Time{}),
		"use of no blob": s.PutBlobUse(ctx, "m", sumB, at, time.Time{}),
	} {
		if err == nil {
			t.Errorf("%s: stored", name)
		}
	}
}

// TestQuarantinedFileInATransaction: a change reads the file it removes in its own transaction, with the same
// answer as a read outside it.
func TestQuarantinedFileInATransaction(t *testing.T) {
	s := quarantineStore(t)
	ctx := context.Background()
	want, err := s.QuarantinedFile(ctx, sumA)
	if err != nil {
		t.Fatal(err)
	}
	err = write(s, func(ctx context.Context, a *Agreed) error {
		got, err := a.QuarantinedFile(ctx, sumA)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("in a transaction: %+v, %v; want %+v", got, err, want)
		}
		if err := a.RemoveQuarantined(ctx, sumA); err != nil {
			return err
		}
		if _, err := a.QuarantinedFile(ctx, sumA); !errors.Is(err, ErrNotFound) {
			t.Errorf("after the removal in the transaction: %v", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
