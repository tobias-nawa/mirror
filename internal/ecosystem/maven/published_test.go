// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package maven

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"
)

func TestModTime(t *testing.T) {
	f := newFakeFetcher()
	f.times["new"] = time.Date(2026, 12, 18, 12, 0, 0, 0, time.FixedZone("x", 3600))
	f.times["epoch"] = time.Unix(0, 0)
	f.times["old"] = firstPublish.Add(-time.Second)
	f.times["first"] = firstPublish
	tests := map[string]time.Time{
		"new": time.Date(2026, 12, 18, 11, 0, 0, 0, time.UTC), "epoch": {}, "old": {}, "first": firstPublish,
	}
	for source, want := range tests {
		got, err := modTime(context.Background(), f, source)
		if err != nil || !got.Equal(want) || got.Location() != time.UTC {
			t.Errorf("modTime(%s) = %v, %v, want %v in UTC", source, got, err, want)
		}
	}
	if got, err := modTime(context.Background(), getOnly{f}, "new"); err != nil || !got.IsZero() {
		t.Errorf("modTime without ModTime = %v, %v, want the zero time", got, err)
	}
}

// publishTimes asks for the newest versions by the order first and for no more than maxTimedVersions of them.
func TestPublishTimesLimit(t *testing.T) {
	a := newAdapter(t)
	tg := target{group: "g", artifact: "a"}
	f := newFakeFetcher()
	var versions []string
	for i := 0; i < maxTimedVersions+5; i++ {
		v := "1." + strconv.Itoa(i)
		versions = append(versions, v)
		f.times[tg.pomPath(v)] = time3340
	}
	times, err := a.publishTimes(context.Background(), f, tg, versions)
	if err != nil || len(times) != maxTimedVersions || len(f.heads) != maxTimedVersions {
		t.Fatalf("publishTimes: %d times, %d requests, %v", len(times), len(f.heads), err)
	}
	if _, ok := times["1.4"]; ok {
		t.Error("asked for one of the oldest versions")
	}
	if !times["1."+strconv.Itoa(maxTimedVersions+4)].Equal(time3340) {
		t.Error("no time for the newest version")
	}
}

func TestPublishTimesCancel(t *testing.T) {
	a := newAdapter(t)
	tg := target{group: "g", artifact: "a"}
	f := newFakeFetcher()
	f.times[tg.pomPath("1.0")] = time3340
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := a.publishTimes(ctx, f, tg, []string{"1.0", "2.0"}); !errors.Is(err, context.Canceled) {
		t.Errorf("publishTimes = %v, want %v", err, context.Canceled)
	}
	times, err := a.publishTimes(context.Background(), f, tg, nil)
	if err != nil || len(times) != 0 {
		t.Errorf("publishTimes of no version = %v, %v", times, err)
	}
}
