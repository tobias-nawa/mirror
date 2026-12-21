// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

// mixedAudit writes six entries: ids 1 to 6, one minute apart, with other fields on ids 2, 4, and 6.
func mixedAudit(t *testing.T, s *Store) {
	t.Helper()
	ctx := context.Background()
	err := s.WriteAudit(ctx, func(w *AuditWriter) error {
		for i := range 6 {
			e := sampleAudit(i)
			if i%2 == 1 {
				e.Kind, e.Code, e.Actor, e.Address, e.Version = "package.block", "cooldown-active", "token:laptop",
					"203.0.113.41", "8.5.0"
			}
			if i == 5 {
				e.Mirror, e.Package = "npm-docs", "react"
			}
			if _, err := w.Append(ctx, e); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func auditIDs(es []AuditEntry) []int64 {
	ids := []int64{}
	for _, e := range es {
		ids = append(ids, e.ID)
	}
	return ids
}

func TestAuditEntriesFilter(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	mixedAudit(t, s)
	all := AuditPage{Limit: 10}
	cases := []struct {
		name string
		f    AuditFilter
		p    AuditPage
		want []int64
	}{
		{"all, newest first", AuditFilter{}, all, []int64{6, 5, 4, 3, 2, 1}},
		{"oldest first", AuditFilter{}, AuditPage{Oldest: true, Limit: 10}, []int64{1, 2, 3, 4, 5, 6}},
		{"kind", AuditFilter{Kind: "package.block"}, all, []int64{6, 4, 2}},
		{"code", AuditFilter{Code: "ok"}, all, []int64{5, 3, 1}},
		{"mirror", AuditFilter{Mirror: "npm-docs"}, all, []int64{6}},
		{"package and version", AuditFilter{Package: "vite", Version: "8.5.0"}, all, []int64{4, 2}},
		{"actor", AuditFilter{Actor: "token:ci1"}, all, []int64{5, 3, 1}},
		{"kinds", AuditFilter{Kinds: []string{"package.block", "package.serve"}}, all, []int64{6, 5, 4, 3, 2, 1}},
		{"one of the kinds", AuditFilter{Kinds: []string{"package.block", "login"}}, all, []int64{6, 4, 2}},
		{"kinds and code", AuditFilter{Kinds: []string{"package.block"}, Code: "ok"}, all, []int64{}},
		{"address", AuditFilter{Address: "203.0.113.41"}, all, []int64{6, 4, 2}},
		{"time range", AuditFilter{From: auditStart.Add(time.Minute), To: auditStart.Add(3 * time.Minute)}, all,
			[]int64{3, 2}},
		{"no match", AuditFilter{Package: "left-pad"}, all, []int64{}},
		{"before", AuditFilter{}, AuditPage{Before: 4, Limit: 2}, []int64{3, 2}},
		{"after", AuditFilter{}, AuditPage{After: 4, Oldest: true, Limit: 10}, []int64{5, 6}},
		{"up to", AuditFilter{}, AuditPage{UpTo: 2, Limit: 10}, []int64{2, 1}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := s.AuditEntries(context.Background(), c.f, c.p)
			if err != nil {
				t.Fatal(err)
			}
			if ids := auditIDs(got); !reflect.DeepEqual(ids, c.want) {
				t.Errorf("ids %v, want %v", ids, c.want)
			}
		})
	}
}

func TestAuditEntriesReadBack(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	written := appendAudit(t, s, 1)[0]
	got, err := s.AuditEntries(context.Background(), AuditFilter{}, AuditPage{Limit: 1})
	if err != nil || len(got) != 1 || !reflect.DeepEqual(got[0], written) {
		t.Fatalf("read %+v, %v; want %+v", got, err, written)
	}
}

// TestLatestAuditEntries reads the newest entry of each mirror, package, and version: ids 2 and 4 are the same
// version of vite, so 4 stands for both.
func TestLatestAuditEntries(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	mixedAudit(t, s)
	ctx := context.Background()
	blocks := AuditFilter{Kind: "package.block"}
	for limit, want := range map[int][]int64{10: {6, 4}, 1: {6}} {
		got, err := s.LatestAuditEntries(ctx, blocks, limit)
		if ids := auditIDs(got); err != nil || !reflect.DeepEqual(ids, want) {
			t.Errorf("limit %d: ids %v, %v; want %v", limit, ids, err, want)
		}
	}
	for _, c := range []struct {
		f     AuditFilter
		limit int
	}{{blocks, 0}, {blocks, MaxAuditLatest + 1}, {AuditFilter{UserAndTokens: -1}, 1}} {
		if _, err := s.LatestAuditEntries(ctx, c.f, c.limit); err == nil {
			t.Errorf("LatestAuditEntries(%+v, %d) passed", c.f, c.limit)
		}
	}
}

func TestCountAudit(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	mixedAudit(t, s)
	ctx := context.Background()
	for _, c := range []struct {
		f          AuditFilter
		upTo       int64
		most, want int
	}{
		{AuditFilter{}, 0, 100, 6},
		{AuditFilter{}, 0, 4, 4},
		{AuditFilter{Kind: "package.block"}, 0, 100, 3},
		{AuditFilter{}, 3, 100, 3},
	} {
		if n, err := s.CountAudit(ctx, c.f, c.upTo, c.most); err != nil || n != c.want {
			t.Errorf("CountAudit(%+v, %d, %d) = %d, %v; want %d", c.f, c.upTo, c.most, n, err, c.want)
		}
	}
	if id, err := s.LastAuditID(ctx); err != nil || id != 6 {
		t.Errorf("LastAuditID = %d, %v", id, err)
	}
}

func TestAuditReadRefuses(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	ctx := context.Background()
	backwards := AuditFilter{From: auditStart, To: auditStart.Add(-time.Minute)}
	far := AuditFilter{To: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)}
	for _, c := range []struct {
		name string
		f    AuditFilter
		p    AuditPage
		want string
	}{
		{"no limit", AuditFilter{}, AuditPage{}, "1 to 1000 entries, not 0"},
		{"long page", AuditFilter{}, AuditPage{Limit: MaxAuditPage + 1}, "not 1001"},
		{"range backwards", backwards, AuditPage{Limit: 1}, "after its end"},
		{"year 10000", far, AuditPage{Limit: 1}, "year 10000"},
		{"many kinds", AuditFilter{Kinds: make([]string, MaxAuditList+1)}, AuditPage{Limit: 1}, "more than 1000"},
		{"negative user", AuditFilter{UserAndTokens: -1}, AuditPage{Limit: 1}, "id starts at 1"},
	} {
		if _, err := s.AuditEntries(ctx, c.f, c.p); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: AuditEntries: %v, want %q", c.name, err, c.want)
		}
	}
	if _, err := s.CountAudit(ctx, backwards, 0, 1); err == nil {
		t.Error("CountAudit of a range that ends before it starts passed")
	}
}

func TestAuditKinds(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	kinds, err := s.AuditKinds(context.Background())
	if err != nil || len(kinds) == 0 || kinds[0] != "alert.acknowledge" {
		t.Fatalf("AuditKinds = %v, %v", kinds, err)
	}
}

func TestAuditOnAClosedStore(t *testing.T) {
	t.Parallel()
	dir := tempDir(t)
	s := mustOpen(t, filepath.Join(dir, "mirror.db"), writeKey(t, dir, "database.key"))
	mustClose(t, s)
	ctx := context.Background()
	if _, err := s.AuditKinds(ctx); err == nil {
		t.Error("AuditKinds passed")
	}
	if _, err := s.AuditEntries(ctx, AuditFilter{}, AuditPage{Limit: 1}); err == nil {
		t.Error("AuditEntries passed")
	}
	if _, err := s.CountAudit(ctx, AuditFilter{}, 0, 1); err == nil {
		t.Error("CountAudit passed")
	}
	if _, err := s.LastAuditID(ctx); err == nil {
		t.Error("LastAuditID passed")
	}
	if _, err := s.AuditEntryAt(ctx, "node-1", 1); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("AuditEntryAt: %v", err)
	}
	if _, err := s.VerifyAudit(ctx, AuditFilter{}, nil); err == nil {
		t.Error("VerifyAudit passed")
	}
	if err := s.WriteAudit(ctx, func(*AuditWriter) error { return nil }); err == nil {
		t.Error("WriteAudit passed")
	}
}

func TestAuditEntryAt(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	mixedAudit(t, s)
	ctx := context.Background()
	all, err := s.AuditEntries(ctx, AuditFilter{}, AuditPage{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	e, err := s.AuditEntryAt(ctx, all[1].Node, all[1].Seq)
	if err != nil || !reflect.DeepEqual(e, all[1]) {
		t.Errorf("%+v, %v", e, err)
	}
	if _, err := s.AuditEntryAt(ctx, all[1].Node, 99); !errors.Is(err, ErrNotFound) {
		t.Errorf("an entry that is not there: %v", err)
	}
}

// TestAuditEntriesOfAUser: the filter of a user selects the entries of the user and of the personal tokens of the
// user, and not those of a machine token or of another user.
func TestAuditEntriesOfAUser(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	ctx := context.Background()
	alice := createUser(t, s, localUser("alice", "admin"))
	bob := createUser(t, s, localUser("bob", "admin"))
	for _, tk := range []Token{sampleToken("p1", alice, "pull", "pull"), sampleToken("p2", alice, "pull", "pull"),
		sampleToken("b1", bob, "pull", "pull"), sampleToken("m1", 0, "pull", "pull")} {
		if err := write(s, func(ctx context.Context, a *Agreed) error { return a.CreateToken(ctx, tk) }); err != nil {
			t.Fatal(err)
		}
	}
	err := s.WriteAudit(ctx, func(w *AuditWriter) error {
		for i, actor := range []string{"user:" + strconv.FormatInt(alice, 10), "token:p1", "token:m1", "token:b1",
			"user:" + strconv.FormatInt(bob, 10), "token:p2", "local:root"} {
			e := sampleAudit(i)
			e.Actor = actor
			if _, err := w.Append(ctx, e); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		f    AuditFilter
		want []int64
	}{
		{AuditFilter{UserAndTokens: alice}, []int64{6, 2, 1}},
		{AuditFilter{UserAndTokens: bob}, []int64{5, 4}},
		{AuditFilter{UserAndTokens: alice, Actor: "token:p1"}, []int64{2}},
		{AuditFilter{UserAndTokens: alice + bob + 7}, []int64{}},
	} {
		got, err := s.AuditEntries(ctx, c.f, AuditPage{Limit: 10})
		if ids := auditIDs(got); err != nil || !reflect.DeepEqual(ids, c.want) {
			t.Errorf("%+v: ids %v, %v; want %v", c.f, ids, err, c.want)
		}
	}
}
