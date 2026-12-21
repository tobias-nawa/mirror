// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package cache

import (
	"errors"
	"testing"

	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/config"
)

func sizePtr(n int64) *config.Size {
	s := config.Size(n)
	return &s
}

// TestRoom: a blob that fits is stored; one over a limit makes a mirror in on evict first, and a mirror in keep or
// a blob kept by a pin leaves the limit broken.
func TestRoom(t *testing.T) {
	f := newEvictFixture(t)
	old := f.put("npm-main", "an old blob", 5)
	if ok, full, err := f.ev.Room(f.ctx, "npm-main", "new", 10); !ok || full != nil || err != nil {
		t.Errorf("a blob that fits: %v, %+v, %v", ok, full, err)
	}
	if ok, _, err := f.ev.Room(f.ctx, "npm-main", old, 1<<40); !ok || err != nil {
		t.Errorf("a blob that is stored already: %v, %v", ok, err)
	}
	f.s.Cache.MaxSize = sizePtr(15)
	if ok, full, err := f.ev.Room(f.ctx, "npm-main", "new", 10); !ok || full != nil || err != nil {
		t.Errorf("a blob that fits after a cleanup run: %v, %+v, %v", ok, full, err)
	}
	if file, _ := f.present(old); file {
		t.Error("the cleanup run left the old blob")
	}
	f.s.Mirrors["npm-main"].Cache.Mode = "keep"
	f.put("npm-main", "kept in keep", 5)
	ok, full, err := f.ev.Room(f.ctx, "npm-main", "new", 10)
	if ok || err != nil || *full != (Full{Setting: "cache.max_size", Limit: 15, Value: 22}) {
		t.Errorf("a mirror in keep: %v, %+v, %v", ok, full, err)
	}
}

// TestRoomOff: a mirror in off stores nothing and names no limit.
func TestRoomOff(t *testing.T) {
	f := newEvictFixture(t)
	f.s.Mirrors["npm-main"].Cache.Mode = "off"
	if ok, full, err := f.ev.Room(f.ctx, "npm-main", "new", 1); ok || full != nil || err != nil {
		t.Errorf("a mirror in off: %v, %+v, %v", ok, full, err)
	}
}

// TestRoomLimits: the free disk comes first, then the global size, then the size of the mirror.
func TestRoomLimits(t *testing.T) {
	f := newEvictFixture(t)
	pinned := f.put("npm-other", "pinned by the file", 1)
	f.record(pinned, "pinned-in-file", "1.0.0")
	f.vol.volume = blob.Volume{Size: 1000, Free: 150}
	ok, full, err := f.ev.Room(f.ctx, "npm-other", "new", 60)
	if ok || err != nil || *full != (Full{Setting: "cache.min_free_disk", Limit: 100, Value: 90}) {
		t.Errorf("free disk: %v, %+v, %v", ok, full, err)
	}
	f.vol.volume.Free = 900
	f.s.Mirrors["npm-other"].Cache.MaxSize = sizePtr(30)
	ok, full, err = f.ev.Room(f.ctx, "npm-other", "new", 20)
	if ok || err != nil || *full != (Full{Setting: "cache.max_size", Mirror: "npm-other", Limit: 30, Value: 38}) {
		t.Errorf("size of the mirror: %v, %+v, %v", ok, full, err)
	}
	f.vol.volumeErr = errors.New("statfs failed")
	if ok, _, err := f.ev.Room(f.ctx, "npm-main", "new", 1); !ok || err == nil {
		t.Errorf("a failed read: %v, %v", ok, err)
	}
	f.vol.volumeErr = nil
	if err := f.st.Close(); err != nil {
		t.Fatal(err)
	}
	if ok, _, err := f.ev.Room(f.ctx, "npm-main", "new", 1); !ok || err == nil {
		t.Errorf("a closed database: %v, %v", ok, err)
	}
}

// TestReserve: the room a store needs makes every limit stricter, and a limit of a mirror stays above 0.
func TestReserve(t *testing.T) {
	l := Limits{MaxSize: 100, MinFree: 10, Mirrors: map[string]MirrorLimits{"a": {MaxSize: 5}, "b": {}}}
	l.reserve(need{Mirror: "a", Bytes: 20})
	l.reserve(need{Mirror: "b", Bytes: 0})
	if l.MaxSize != 80 || l.MinFree != 30 || l.Mirrors["a"].MaxSize != 1 || l.Mirrors["b"].MaxSize != 0 {
		t.Errorf("limits %+v", l)
	}
}
