// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"errors"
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
