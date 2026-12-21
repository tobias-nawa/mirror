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

var feedTime = time.Date(2026, 12, 19, 19, 30, 4, 358848553, time.UTC)

func sampleFeedRecords() []FeedRecord {
	return []FeedRecord{
		{Ecosystem: "npm", ID: "MAL-2025-1", Modified: feedTime, Entries: []FeedEntry{
			{Type: "npm", Name: "chalk", Data: []byte(`{"versions":["5.6.1"]}`)},
			{Type: "npm", Name: "*", Data: []byte(`{"failed":true}`)},
		}},
		{Ecosystem: "npm", ID: "MAL-2025-2", Modified: feedTime.Add(-time.Hour), Withdrawn: feedTime,
			Entries: []FeedEntry{{Type: "npm", Name: "chalk", Data: []byte(`{}`)}}},
		{Ecosystem: "PyPI", ID: "MAL-2025-1", Modified: feedTime},
	}
}

func TestFeedSource(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	if _, err := s.FeedSource(ctx, "npm"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("FeedSource before an update: %v, want ErrNotFound", err)
	}
	src := FeedSource{Ecosystem: "npm", ReadAt: feedTime, ListModified: "Sat, 19 Dec 2026 19:33:30 GMT"}
	for _, put := range []FeedSource{{Ecosystem: "npm", ReadAt: feedTime.Add(-time.Hour)}, src} {
		if err := s.PutFeedSource(ctx, put); err != nil {
			t.Fatal(err)
		}
	}
	want := src
	want.ReadAt = feedTime.Truncate(time.Microsecond)
	if got, err := s.FeedSource(ctx, "npm"); err != nil || got != want {
		t.Errorf("FeedSource = %+v, %v; want %+v", got, err, want)
	}
	for _, bad := range []FeedSource{
		{Ecosystem: "npm", ReadAt: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)},
		{Ecosystem: "OCI", ReadAt: feedTime},
	} {
		if err := s.PutFeedSource(ctx, bad); err == nil {
			t.Errorf("PutFeedSource(%+v) succeeded", bad)
		}
	}
	sweep(t, "FeedSource", func(ctx context.Context) error { _, err := s.FeedSource(ctx, "npm"); return err })
	sweep(t, "PutFeedSource", func(ctx context.Context) error { return s.PutFeedSource(ctx, src) })
}

func TestFeedRecords(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	if err := s.PutFeedRecords(ctx, sampleFeedRecords()); err != nil {
		t.Fatal(err)
	}
	times, err := s.FeedRecordTimes(ctx, "npm")
	if err != nil || len(times) != 2 || !times["MAL-2025-1"].Equal(feedTime) {
		t.Fatalf("FeedRecordTimes = %v, %v; want 2 records with nanoseconds", times, err)
	}
	got, err := s.FeedEntries(ctx, "npm", "chalk", "*")
	if err != nil || len(got) != 3 {
		t.Fatalf("FeedEntries = %+v, %v; want 3", got, err)
	}
	if got[2].ID != "MAL-2025-2" || !got[2].Withdrawn.Equal(feedTime.Truncate(time.Microsecond)) ||
		!got[0].Withdrawn.IsZero() {
		t.Errorf("FeedEntries = %+v; want the withdrawn time of MAL-2025-2 only", got)
	}
	if got, err := s.FeedEntries(ctx, "npm"); err != nil || got != nil {
		t.Errorf("FeedEntries without names = %v, %v", got, err)
	}
}

// TestFeedRecordsReplaced: a record put again replaces its entries; a removed record takes its entries along.
func TestFeedRecordsReplaced(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	if err := s.PutFeedRecords(ctx, sampleFeedRecords()); err != nil {
		t.Fatal(err)
	}
	again := sampleFeedRecords()[0]
	again.Entries = again.Entries[:1]
	if err := s.PutFeedRecords(ctx, []FeedRecord{again}); err != nil {
		t.Fatal(err)
	}
	if err := s.WriteAgreed(ctx, func(a *Agreed) error {
		return a.DeleteFeedRecords(ctx, "npm", []string{"MAL-2025-2", "MAL-9"})
	}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.FeedEntries(ctx, "npm", "chalk", "*"); err != nil || len(got) != 1 || got[0].ID != "MAL-2025-1" {
		t.Errorf("after the replace and the removal: %+v, %v", got, err)
	}
	if times, _ := s.FeedRecordTimes(ctx, "PyPI"); len(times) != 1 {
		t.Errorf("the record of PyPI was touched: %v", times)
	}

	recs := sampleFeedRecords()
	sweep(t, "PutFeedRecords", func(ctx context.Context) error { return s.PutFeedRecords(ctx, recs) })
	sweep(t, "FeedRecordTimes", func(ctx context.Context) error { _, err := s.FeedRecordTimes(ctx, "npm"); return err })
	sweep(t, "FeedEntries", func(ctx context.Context) error { _, err := s.FeedEntries(ctx, "npm", "chalk"); return err })
	sweep(t, "DeleteFeedRecords", func(ctx context.Context) error {
		return s.WriteAgreed(ctx, func(a *Agreed) error { return a.DeleteFeedRecords(ctx, "npm", []string{"MAL-2025-2"}) })
	})
}

func TestFeedRecordsRefused(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	good := sampleFeedRecords()[0]
	cases := []struct {
		name   string
		change func(*FeedRecord)
		want   string
	}{
		{"no modified time", func(r *FeedRecord) { r.Modified = time.Time{} }, "modified time is missing"},
		{"withdrawn out of range", func(r *FeedRecord) { r.Withdrawn = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) },
			"year 10000"},
		{"not a MAL id", func(r *FeedRecord) { r.ID = "GHSA-1" }, "store the feed record"},
		{"unknown type", func(r *FeedRecord) { r.Entries[0].Type = "oci" }, "store an entry"},
	}
	for _, c := range cases {
		r := good
		r.Entries = append([]FeedEntry(nil), good.Entries...)
		c.change(&r)
		if err := s.PutFeedRecords(ctx, []FeedRecord{r}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	if times, err := s.FeedRecordTimes(ctx, "npm"); err != nil || len(times) != 0 {
		t.Errorf("a refused record left %v, %v", times, err)
	}
	if _, err := s.db.writable.Exec("INSERT INTO feed_records (ecosystem, id, modified) VALUES ('npm', 'MAL-1', 'x')"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.FeedRecordTimes(ctx, "npm"); err == nil || !strings.Contains(err.Error(), `"x"`) {
		t.Errorf("FeedRecordTimes with a broken time: %v", err)
	}
}

func putMark(s *Store, m QuarantineMark) (bool, error) {
	var added bool
	err := s.WriteAgreed(context.Background(), func(a *Agreed) error {
		var err error
		added, err = a.PutQuarantineMark(context.Background(), m)
		return err
	})
	return added, err
}

func TestQuarantineMarks(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	m := QuarantineMark{SHA256: [32]byte{1}, Type: "npm", Package: "chalk", Version: "5.6.1", Report: "MAL-2025-1",
		MarkedAt: feedTime}
	if _, err := s.QuarantineMark(ctx, m.SHA256); !errors.Is(err, ErrNotFound) {
		t.Fatalf("QuarantineMark before a put: %v", err)
	}
	if added, err := putMark(s, m); err != nil || !added {
		t.Fatalf("first put: %v, %v", added, err)
	}
	other := m
	other.Report = "MAL-2025-2"
	if added, err := putMark(s, other); err != nil || added {
		t.Errorf("second put of the same file: %v, %v; want false, nil", added, err)
	}
	want := m
	want.MarkedAt = feedTime.Truncate(time.Microsecond)
	if got, err := s.QuarantineMark(ctx, m.SHA256); err != nil || got != want {
		t.Errorf("QuarantineMark = %+v, %v; want %+v", got, err, want)
	}
	for _, bad := range []QuarantineMark{
		{SHA256: [32]byte{2}, Type: "npm", Package: "chalk", Version: "1", MarkedAt: feedTime},
		{SHA256: [32]byte{2}, Type: "npm", Package: "chalk", Version: "1", Report: "MAL-1",
			MarkedAt: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)},
		{SHA256: [32]byte{2}, Type: "docker", Package: "chalk", Version: "1", Report: "MAL-1", MarkedAt: feedTime},
	} {
		if _, err := putMark(s, bad); err == nil {
			t.Errorf("put of %+v succeeded", bad)
		}
	}
	sweep(t, "QuarantineMark", func(ctx context.Context) error { _, err := s.QuarantineMark(ctx, m.SHA256); return err })
	fresh := m
	fresh.SHA256 = [32]byte{9}
	sweep(t, "PutQuarantineMark", func(ctx context.Context) error {
		return s.WriteAgreed(ctx, func(a *Agreed) error { _, err := a.PutQuarantineMark(ctx, fresh); return err })
	})
}

func TestFeedCandidates(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	for i, p := range []struct{ pkg, version string }{{"chalk", "5.6.1"}, {"chalk", "5.6.0"}, {"debug", "4.4.2"}} {
		r := sampleRecord()
		r.Type, r.Package, r.Version, r.File = "npm", p.pkg, p.version, p.pkg+".tgz"
		r.SHA256 = [32]byte{byte(i + 1)}
		if err := putHashRecord(s, r); err != nil {
			t.Fatal(err)
		}
	}
	putPrivateChalk(t, s)
	if err := s.PutFeedRecords(ctx, sampleFeedRecords()[:1]); err != nil {
		t.Fatal(err)
	}
	got, err := s.FeedCandidates(ctx, "npm")
	// chalk matches its entry and the entry "*", also the private record of corp; debug matches "*".
	if err != nil || len(got) != 7 || got[0].Package != "chalk" || got[0].SHA256 != [32]byte{2} {
		t.Fatalf("FeedCandidates = %+v, %v", got, err)
	}
	wantPrivateCandidates(t, got, 2)
	if _, err := putMark(s, QuarantineMark{SHA256: [32]byte{2}, Type: "npm", Package: "chalk", Version: "5.6.0",
		Report: "MAL-2025-1", MarkedAt: feedTime}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.FeedCandidates(ctx, "npm"); err != nil || len(got) != 5 {
		t.Errorf("a marked file is still a candidate: %+v, %v", got, err)
	}
	if got, err := s.FeedCandidates(ctx, "pypi"); err != nil || len(got) != 0 {
		t.Errorf("FeedCandidates of pypi = %+v, %v", got, err)
	}
	sweep(t, "FeedCandidates", func(ctx context.Context) error { _, err := s.FeedCandidates(ctx, "npm"); return err })
}

// putPrivateChalk stores a hash record of the mirror corp for chalk 5.6.1, which the feed checks as well.
func putPrivateChalk(t *testing.T, s *Store) {
	t.Helper()
	priv := sampleRecord()
	priv.Mirror, priv.Type, priv.Package, priv.Version, priv.File = "corp", "npm", "chalk", "5.6.1", "chalk.tgz"
	priv.SHA256 = [32]byte{9}
	if err := putHashRecord(s, priv); err != nil {
		t.Fatal(err)
	}
}

func wantPrivateCandidates(t *testing.T, got []FeedCandidate, want int) {
	t.Helper()
	n := 0
	for _, c := range got {
		if c.Mirror == "corp" && c.SHA256 == [32]byte{9} {
			n++
		}
	}
	if n != want {
		t.Fatalf("the private record is a candidate %d times, want %d", n, want)
	}
}
