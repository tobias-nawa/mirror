// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"errors"
	"fmt"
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
		"INSERT INTO pins (mirror, package, version, pinned_by, pinned_at) VALUES ('npm-main', 'left-pad', "+
			"'1.3.0', 'alice', 1)")
	return s
}

func TestPackages(t *testing.T) {
	s := cacheStore(t)
	got, err := s.Packages(context.Background(), "npm")
	want := []StoredPackage{{"axios", time.UnixMicro(20).UTC()}, {"left-pad", time.UnixMicro(30).UTC()},
		{"vite", time.UnixMicro(3).UTC()}}
	if err != nil || fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("Packages = %v, %v; want %v", got, err, want)
	}
	if got, err := s.Packages(context.Background(), "npm", "vite", "left-pad", "gone"); err != nil || len(got) != 2 ||
		got[0].Name != "left-pad" {
		t.Errorf("two packages: %v, %v", got, err)
	}
	if got, err := s.Packages(context.Background(), "pypi"); err != nil || len(got) != 0 {
		t.Errorf("packages of pypi: %v, %v", got, err)
	}
	defer func(n int) { maxPackages = n }(maxPackages)
	maxPackages = 2
	if _, err := s.Packages(context.Background(), "npm"); !errors.Is(err, ErrTooMany) {
		t.Errorf("too many packages: %v", err)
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
	got, err := s.BlobUses(ctx, sumA)
	if err != nil || len(got) != 2 || got[0].Mirror != "npm-main" || !got[0].Pinned || got[1].Pinned ||
		got[0].File != "left-pad-1.3.0.tgz" {
		t.Errorf("BlobUses = %+v, %v", got, err)
	}
	defer func(n int) { maxBlobUses = n }(maxBlobUses)
	maxBlobUses = 1
	if _, err := s.BlobUses(ctx, sumA); !errors.Is(err, ErrTooMany) {
		t.Errorf("too many uses: %v", err)
	}
}

func TestCacheUses(t *testing.T) {
	s := cacheStore(t)
	ctx := context.Background()
	if err := s.PutQuarantineFile(ctx, QuarantineFile{SHA256: sumC, Cause: CauseBlobDamaged, Expected: sumB,
		MovedAt: time.UnixMicro(5)}); err != nil {
		t.Fatal(err)
	}
	all, per, q, err := s.CacheUses(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if all != (CacheUse{Bytes: 407, Blobs: 3, PinnedBytes: 100}) || q != (QuarantineUse{Files: 1, Bytes: 300}) {
		t.Errorf("CacheUses = %+v, %+v", all, q)
	}
	want := []CacheUse{{"npm-main", 400, 2, 100}, {"npm-other", 100, 1, 0}}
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

func TestQuarantineMirrorsCapped(t *testing.T) {
	s := cacheStore(t)
	ctx := context.Background()
	var values []string
	for i := range maxQuarantineMirrors + 1 {
		values = append(values, fmt.Sprintf("('m%03d', '%s', 1, 0)", i, sumD))
	}
	exec(t, s, "INSERT INTO blob_uses VALUES "+strings.Join(values, ", "))
	if err := s.PutQuarantineFile(ctx, QuarantineFile{SHA256: sumD, Cause: CauseMalware,
		MovedAt: time.UnixMicro(1)}); err != nil {
		t.Fatal(err)
	}
	f, err := s.QuarantinedFile(ctx, sumD)
	if err != nil || len(f.Mirrors) != maxQuarantineMirrors || !f.More {
		t.Errorf("QuarantinedFile: %d mirrors, more %v, %v", len(f.Mirrors), f.More, err)
	}
	if err := s.PutQuarantineFile(ctx, QuarantineFile{SHA256: sumA, Cause: CauseMalware,
		MovedAt: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)}); err == nil {
		t.Error("a move in the year 10000 was stored")
	}
	if err := s.PutQuarantineFile(ctx, QuarantineFile{SHA256: "x", Cause: CauseMalware,
		MovedAt: time.UnixMicro(1)}); err == nil {
		t.Error("a file with a bad name was stored")
	}
}

// TestCacheReadsFail: each read reports a database that fails.
func TestCacheReadsFail(t *testing.T) {
	s := cacheStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	reads := map[string]func() error{
		"Packages":           func() error { _, err := s.Packages(ctx, "npm"); return err },
		"VersionSights":      func() error { _, err := s.VersionSights(ctx, "npm", "x"); return err },
		"PackageHashRecords": func() error { _, err := s.PackageHashRecords(ctx, "npm", "x"); return err },
		"FileStates":         func() error { _, err := s.FileStates(ctx, "m", []string{sumA}); return err },
		"Blobs":              func() error { _, err := s.Blobs(ctx, BlobQuery{Limit: 1}); return err },
		"BlobOf":             func() error { _, err := s.BlobOf(ctx, sumA); return err },
		"BlobUses":           func() error { _, err := s.BlobUses(ctx, sumA); return err },
		"CacheUses":          func() error { _, _, _, err := s.CacheUses(ctx); return err },
		"mirrorUses":         func() error { _, err := s.mirrorUses(ctx); return err },
		"QuarantinedFiles":   func() error { _, err := s.QuarantinedFiles(ctx); return err },
		"quarantineMirrors": func() error {
			return s.quarantineMirrors(ctx, []Quarantined{{QuarantineFile: QuarantineFile{SHA256: sumA}}})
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
		ReleasedAt: releasedAt}
}

// checkRemoved checks that the release id is gone and cannot be removed again.
func checkRemoved(t *testing.T, s *Store, id int64) {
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
	if got, err := s.MalwareRelease(ctx, first.ID); err != nil || got != first {
		t.Errorf("MalwareRelease = %+v, %v; want %+v", got, err, first)
	}
	err = write(s, func(ctx context.Context, a *Agreed) error {
		if got, err := a.MalwareRelease(ctx, second.ID); err != nil || got != second {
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
	checkRemoved(t, s, first.ID)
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
