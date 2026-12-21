// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"errors"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

func putPublishTime(s *Store, p PublishTime) error {
	return s.WriteAgreed(context.Background(), func(a *Agreed) error { return a.PutPublishTime(context.Background(), p) })
}

func samplePublishTime() PublishTime {
	return PublishTime{
		PublishKey: PublishKey{Type: "npm", Package: "left-pad", Version: "1.3.0"},
		Published:  time.Date(2018, 4, 9, 1, 0, 0, 123456789, time.UTC),
		FirstSeen:  time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC),
	}
}

func TestPublishTimePutOnce(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	p := samplePublishTime()
	if err := putPublishTime(s, p); err != nil {
		t.Fatal(err)
	}
	want := p
	// The store keeps microseconds.
	want.Published = p.Published.Truncate(time.Microsecond)
	if got, err := s.PublishTime(ctx, p.PublishKey); err != nil || got != want {
		t.Fatalf("read %+v, %v; want %+v", got, err, want)
	}

	// The same time read again later is no change, also with digits below a microsecond that differ.
	again := p
	again.Published = want.Published.Add(500 * time.Nanosecond)
	again.FirstSeen = p.FirstSeen.Add(time.Hour)
	if err := putPublishTime(s, again); err != nil {
		t.Errorf("a second put of the same time: %v", err)
	}

	for _, shift := range []time.Duration{-time.Hour, time.Microsecond, 24 * time.Hour} {
		later := p
		later.Published = p.Published.Add(shift)
		err := putPublishTime(s, later)
		var conflict *PublishTimeConflict
		if !errors.Is(err, ErrPublishTimeChanged) || !errors.As(err, &conflict) {
			t.Fatalf("put of a time moved by %v: %v, want ErrPublishTimeChanged", shift, err)
		}
		if conflict.Stored != want || !strings.Contains(err.Error(), "2018-04-09T01:00:00.123456Z") {
			t.Errorf("the error %q carries %+v, want the stored time", err, conflict.Stored)
		}
	}
	if got, err := s.PublishTime(ctx, p.PublishKey); err != nil || got != want {
		t.Errorf("after the refused puts: %+v, %v", got, err)
	}
}

func TestPublishTimePerFile(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	version := PublishTime{
		PublishKey: PublishKey{Type: "pypi", Package: "requests", Version: "2.32.3"},
		Published:  time.Date(2024, 5, 29, 15, 37, 47, 0, time.UTC),
		FirstSeen:  time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC),
	}
	file := version
	file.File = "requests-2.32.3-py3-none-any.whl"
	file.Published = version.Published.Add(time.Minute)
	if err := errors.Join(putPublishTime(s, version), putPublishTime(s, file)); err != nil {
		t.Fatal(err)
	}
	for _, p := range []PublishTime{version, file} {
		if got, err := s.PublishTime(ctx, p.PublishKey); err != nil || got != p {
			t.Errorf("read %+v, %v; want %+v", got, err, p)
		}
	}
	other := file.PublishKey
	other.File = "requests-2.32.3.tar.gz"
	if _, err := s.PublishTime(ctx, other); !errors.Is(err, ErrNotFound) {
		t.Errorf("a file without its own time: %v, want ErrNotFound", err)
	}
	if !strings.Contains(other.String(), `file "requests-2.32.3.tar.gz"`) {
		t.Errorf("String: %s", other)
	}
}

func TestPublishTimeRefusesInput(t *testing.T) {
	s := newStore(t)
	edit := func(f func(*PublishTime)) PublishTime {
		p := samplePublishTime()
		f(&p)
		return p
	}
	cases := []struct {
		name string
		p    PublishTime
		want string
	}{
		{"no type", edit(func(p *PublishTime) { p.Type = "" }), "needs a package type"},
		{"no package", edit(func(p *PublishTime) { p.Package = "" }), "needs a package type"},
		{"no version", edit(func(p *PublishTime) { p.Version = "" }), "needs a package type"},
		{"no time", edit(func(p *PublishTime) { p.Published = time.Time{} }), "the time is missing"},
		{"no first sight", edit(func(p *PublishTime) { p.FirstSeen = time.Time{} }), "first seen is missing"},
		{"far future", edit(func(p *PublishTime) { p.Published = time.Date(300000, 1, 1, 0, 0, 0, 0, time.UTC) }),
			"year 300000"},
		{"unknown type", edit(func(p *PublishTime) { p.Type = "gem" }), "CHECK"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := putPublishTime(s, c.p)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("put: %v, want an error with %q", err, c.want)
			}
			if _, err := s.PublishTime(context.Background(), c.p.PublishKey); !errors.Is(err, ErrNotFound) {
				t.Errorf("a refused time was stored: %v", err)
			}
		})
	}
}

func TestPublishTimeOnAClosedStore(t *testing.T) {
	s, _ := rawStore(t)
	if err := s.db.Close(); err != nil {
		t.Fatal(err)
	}
	_, err := s.PublishTime(context.Background(), samplePublishTime().PublishKey)
	if err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("PublishTime: %v", err)
	}
}

// TestSeenVersions: the publish times and hash records of the named packages, a row per file, and nothing of
// another package or type.
func TestSeenVersions(t *testing.T) {
	s := newStore(t)
	p := samplePublishTime()
	other := p
	other.Package = "right-pad"
	file := p
	file.Version, file.File = "1.4.0", "left-pad-1.4.0.tgz"
	for _, x := range []PublishTime{p, other, file} {
		if err := putPublishTime(s, x); err != nil {
			t.Fatal(err)
		}
	}
	rec := sampleRecord()
	rec.Version, rec.File = "2.0.0", "left-pad-2.0.0.tgz"
	if err := write(s, func(ctx context.Context, a *Agreed) error { return a.PutHashRecord(ctx, rec) }); err != nil {
		t.Fatal(err)
	}
	got, err := s.SeenVersions(context.Background(), "npm", "left-pad", "Left-Pad")
	var lines []string
	for _, v := range got {
		lines = append(lines, v.Version+"/"+v.File+"/"+strconv.FormatBool(v.Published.IsZero()))
	}
	sort.Strings(lines)
	if want := "1.3.0//false 1.4.0/left-pad-1.4.0.tgz/false 2.0.0/left-pad-2.0.0.tgz/true"; err != nil ||
		strings.Join(lines, " ") != want {
		t.Errorf("%v %v, want %s", err, lines, want)
	}
	if got, err := s.SeenVersions(context.Background(), "pypi", "left-pad"); err != nil || len(got) != 0 {
		t.Errorf("another type: %v %v", got, err)
	}
	if got, err := s.SeenVersions(context.Background(), "npm"); err != nil || got != nil {
		t.Errorf("no names: %v %v", got, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SeenVersions(context.Background(), "npm", "left-pad"); err == nil {
		t.Error("a closed database")
	}
}

// TestVersionSights: a sight is stored once and found by its type, version, and any of the names.
func TestVersionSights(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)
	put := func(v VersionSight) error {
		return write(s, func(ctx context.Context, a *Agreed) error { return a.PutVersionSight(ctx, v) })
	}
	sight := VersionSight{Type: "pypi", Package: "demo", Version: "1.0", FirstSeen: at}
	for range 2 {
		if err := put(sight); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		typ, version string
		names        []string
		want         bool
	}{
		{"pypi", "1.0", []string{"demo", "Demo"}, true},
		{"pypi", "1.0", []string{"Demo"}, false},
		{"pypi", "2.0", []string{"demo"}, false},
		{"npm", "1.0", []string{"demo"}, false},
		{"pypi", "1.0", nil, false},
	} {
		if got, err := s.VersionSighted(ctx, c.typ, c.version, c.names...); err != nil || got != c.want {
			t.Errorf("%+v: %v %v", c, got, err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.VersionSighted(ctx, "pypi", "1.0", "demo"); err == nil {
		t.Error("a closed database")
	}
}

// TestVersionSightGuards: the guard triggers refuse a change, a deletion, an oversized row, and a package with too
// many sights.
func TestVersionSightGuards(t *testing.T) {
	s := newStore(t)
	at := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)
	put := func(v VersionSight) error {
		return write(s, func(ctx context.Context, a *Agreed) error { return a.PutVersionSight(ctx, v) })
	}
	if err := put(VersionSight{Type: "pypi", Package: "demo", Version: "1.0", FirstSeen: at}); err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]VersionSight{
		"no version":   {Type: "pypi", Package: "demo", FirstSeen: at},
		"no time":      {Type: "pypi", Package: "demo", Version: "3.0", FirstSeen: time.Time{}.Add(-time.Hour)},
		"long name":    {Type: "pypi", Package: strings.Repeat("a", 1025), Version: "1.0", FirstSeen: at},
		"long version": {Type: "pypi", Package: "demo", Version: strings.Repeat("1", 257), FirstSeen: at},
	} {
		if err := put(v); err == nil {
			t.Errorf("%s was stored", name)
		}
	}
	for _, q := range []string{"UPDATE version_sights SET first_seen_at = 1", "DELETE FROM version_sights",
		"INSERT INTO version_sights VALUES ('pypi', 'demo', '1.0', 1)"} {
		if _, err := s.db.writable.Exec(q); err == nil {
			t.Errorf("%s ran", q)
		}
	}
	// A package one sight below the bound.
	if err := put(VersionSight{Type: "npm", Package: "many", Version: "v1", FirstSeen: at}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.writable.Exec("UPDATE version_sight_counts SET n = 99999 WHERE package = 'many'"); err != nil {
		t.Fatal(err)
	}
	if err := put(VersionSight{Type: "npm", Package: "many", Version: "v0", FirstSeen: at}); err != nil {
		t.Errorf("the last sight of a package: %v", err)
	}
	if err := put(VersionSight{Type: "npm", Package: "many", Version: "w", FirstSeen: at}); err == nil {
		t.Error("a package with too many sights took one more")
	}
}

// TestTagDigest: a tag digest is stored, read in and outside a transaction, and moved; the schema keeps the first
// sights and refuses a digest that is not sha256.
func TestTagDigest(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	put := func(td TagDigest) error {
		return s.WriteAgreed(ctx, func(a *Agreed) error { return a.PutTagDigest(ctx, td) })
	}
	da, db := "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64)
	first := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	td := TagDigest{Mirror: "hub", Repository: "library/alpine", Tag: "3", Served: da, FirstSeen: first}
	if _, err := s.TagDigest(ctx, "hub", "library/alpine", "3"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("before the put: %v", err)
	}
	if err := put(td); err != nil {
		t.Fatal(err)
	}
	moved := td
	moved.Moved, moved.MovedSeen = db, first.Add(time.Hour)
	moved.Noted, moved.NotedAt = db, first.Add(time.Hour)
	if err := put(moved); err != nil {
		t.Fatal(err)
	}
	var inTx TagDigest
	err := s.WriteAgreed(ctx, func(a *Agreed) error {
		var err error
		inTx, err = a.TagDigest(ctx, "hub", "library/alpine", "3")
		return err
	})
	if got, rerr := s.TagDigest(ctx, "hub", "library/alpine", "3"); rerr != nil || err != nil || got != moved ||
		inTx != moved {
		t.Fatalf("read %+v and %+v, %v %v; want %+v", got, inTx, rerr, err, moved)
	}
	for name, bad := range map[string]TagDigest{
		"no tag":                    {Mirror: "hub", Repository: "r", Served: da, FirstSeen: first},
		"moved without first sight": {Mirror: "hub", Repository: "r", Tag: "1", Served: da, Moved: db, FirstSeen: first},
		"far time": {Mirror: "hub", Repository: "r", Tag: "1", Served: da,
			FirstSeen: first.AddDate(9000, 0, 0)},
		"no sha256": {Mirror: "hub", Repository: "r", Tag: "1", Served: "md5:x", FirstSeen: first},
		"moved first sight changed": func() TagDigest {
			m := moved
			m.MovedSeen = first.Add(2 * time.Hour)
			return m
		}(),
		"noted without its time": {Mirror: "hub", Repository: "r", Tag: "1", Served: da, Noted: db,
			FirstSeen: first},
		"moved to the served digest": func() TagDigest {
			m := moved
			m.Moved = da
			return m
		}(),
	} {
		if err := put(bad); err == nil {
			t.Errorf("%s: stored", name)
		}
	}
	for stmt, want := range map[string]string{
		"INSERT OR REPLACE INTO oci_tag_digests (mirror, repository, tag, served_digest, first_seen_at) " +
			"VALUES ('hub', 'library/alpine', '3', '" + db + "', 1)": "never replaced",
		"UPDATE oci_tag_digests SET first_seen_at = 1": "keeps its name",
		"DELETE FROM oci_tag_digests":                  "never deleted",
	} {
		err := s.WriteAgreed(ctx, func(a *Agreed) error {
			_, err := a.tx.ExecContext(ctx, stmt)
			return err
		})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", stmt, err)
		}
	}
}
