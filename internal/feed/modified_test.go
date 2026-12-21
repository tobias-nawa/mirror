// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package feed

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

const modifiedList = "2026-12-18T17:45:05.137326299Z,MAL-2026-3\n" +
	"2026-12-18T17:45:05.137326299Z,GHSA-mcxg-3vgg-9774\n" +
	"2026-12-18T10:00:00Z,MAL-2026-2\n" +
	"2025-01-29T16:47:14.527876Z,PYSEC-2022-15\n"

func TestReadModifiedIDs(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		list  string
		since time.Time
		ids   []string
	}{
		{"whole list", modifiedList, time.Time{}, []string{"MAL-2026-3", "GHSA-mcxg-3vgg-9774", "MAL-2026-2", "PYSEC-2022-15"}},
		{"stops at the first older line", modifiedList, time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC),
			[]string{"MAL-2026-3", "GHSA-mcxg-3vgg-9774", "MAL-2026-2"}},
		{"keeps a line at since", modifiedList, time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC),
			[]string{"MAL-2026-3", "GHSA-mcxg-3vgg-9774", "MAL-2026-2"}},
		{"nothing new", modifiedList, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), nil},
		{"no final newline", strings.TrimSuffix(modifiedList, "\n"), time.Time{},
			[]string{"MAL-2026-3", "GHSA-mcxg-3vgg-9774", "MAL-2026-2", "PYSEC-2022-15"}},
		{"CRLF line ends", "2026-12-18T10:00:00Z,MAL-1\r\n2026-12-17T10:00:00Z,MAL-2\r\n", time.Time{}, []string{"MAL-1", "MAL-2"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ReadModifiedIDs(strings.NewReader(tt.list), tt.since)
			if err != nil {
				t.Fatal(err)
			}
			ids := make([]string, 0, len(got))
			for _, m := range got {
				ids = append(ids, m.ID)
			}
			if !slices.Equal(ids, tt.ids) {
				t.Errorf("ids = %q, want %q", ids, tt.ids)
			}
		})
	}
}

func TestReadModifiedIDsTime(t *testing.T) {
	t.Parallel()
	got, err := ReadModifiedIDs(strings.NewReader(modifiedList), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2026, 12, 18, 17, 45, 5, 137326299, time.UTC)
	if !got[0].Modified.Equal(want) {
		t.Errorf("time = %v, want %v", got[0].Modified, want)
	}
}

func TestReadModifiedIDsRefuses(t *testing.T) {
	t.Parallel()
	const ok = "2026-12-18T10:00:00Z,MAL-1\n"
	tests := []struct {
		name, list, want string
	}{
		{"empty", "", "is empty"},
		{"empty line", ok + "\n" + ok, "has no comma"},
		{"no comma", "2026-12-18T10:00:00Z MAL-1\n", "has no comma"},
		{"two commas", "2026-12-18T10:00:00Z,MAL-1,x\n", "id has a character"},
		{"top-level list form", "2026-12-18T10:00:00Z,npm/MAL-1\n", "id has a character"},
		{"dot dot id", "2026-12-18T10:00:00Z,..\n", "id has a character"},
		{"empty id", "2026-12-18T10:00:00Z,\n", "id has a character"},
		{"id too long", "2026-12-18T10:00:00Z,MAL-" + strings.Repeat("1", maxIDLen) + "\n", "longer than"},
		{"carriage return inside", "2026-12-18T10:00:00Z,MAL-1\rMAL-2\n", "id has a character"},
		{"time with offset", "2026-12-18T10:00:00+01:00,MAL-1\n", "not a time in UTC"},
		{"time without date", "10:00:00Z,MAL-1\n", "not an RFC 3339 time"},
		{"invalid UTF-8", "2026-12-18T10:00:00Z,MAL-\xff\n", "id has a character"},
		{"newer than the line before", ok + "2026-12-18T10:00:01Z,MAL-2\n", "newer than the line before"},
		{"line too long", strings.Repeat("a", maxListLineLen+3) + "\n", "longer than"},
		{"line one byte too long", strings.Repeat("a", maxListLineLen+1) + "\n", "longer than"},
		{"line too long without a newline", strings.Repeat("a", 5000), "longer than"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ReadModifiedIDs(strings.NewReader(tt.list), time.Time{})
			if err == nil {
				t.Fatalf("accepted: %+v", got)
			}
			if !strings.HasPrefix(err.Error(), "feed: modified list") || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestReadModifiedIDsLineLimit(t *testing.T) {
	saved := maxListLines
	maxListLines = 3
	t.Cleanup(func() { maxListLines = saved })
	line := "2026-12-18T10:00:00Z,MAL-1\n"
	if _, err := ReadModifiedIDs(strings.NewReader(strings.Repeat(line, 3)), time.Time{}); err != nil {
		t.Fatalf("3 lines: %v", err)
	}
	_, err := ReadModifiedIDs(strings.NewReader(strings.Repeat(line, 4)), time.Time{})
	if err == nil || !strings.Contains(err.Error(), "more than 3 lines") {
		t.Fatalf("4 lines: %v", err)
	}
}

func TestReadModifiedIDsReadError(t *testing.T) {
	t.Parallel()
	cause := errors.New("connection reset")
	_, err := ReadModifiedIDs(iotest.ErrReader(cause), time.Time{})
	if !errors.Is(err, cause) {
		t.Fatalf("error %v, want it to wrap %v", err, cause)
	}
}
