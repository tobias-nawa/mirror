// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package cache

import (
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

var planNow = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

// use is a use of the blob named by one letter, last used days before planNow.
func use(mirror, blob string, size int64, days int) store.UseOfBlob {
	return store.UseOfBlob{Mirror: mirror, SHA256: strings.Repeat(blob, 64), Size: size,
		LastUsed: planNow.Add(-time.Duration(days) * 24 * time.Hour)}
}

// ends writes the ends of a plan as mirror/letter:reason, and the dropped blobs as their letters.
func ends(p Plan) (string, string) {
	var out []string
	for _, e := range p.Ends {
		out = append(out, e.Mirror+"/"+e.SHA256[:1]+":"+e.Reason)
	}
	var drop []string
	for _, sum := range slices.Sorted(maps.Keys(p.Drop)) {
		drop = append(drop, sum[:1])
	}
	return strings.Join(out, " "), strings.Join(drop, "")
}

func on(maxUnusedDays int, maxSize int64) MirrorLimits {
	return MirrorLimits{Mode: "on", MaxSize: maxSize, MaxUnused: time.Duration(maxUnusedDays) * 24 * time.Hour}
}

func TestMakePlan(t *testing.T) {
	pinned := use("a", "c", 10, 50)
	pinned.Pinned = true
	for _, tc := range []struct {
		name    string
		uses    []store.UseOfBlob
		unused  []store.UnusedBlob
		limits  Limits
		ends    string
		dropped string
	}{
		{name: "within every limit", uses: []store.UseOfBlob{use("a", "a", 10, 1)},
			limits: Limits{Mirrors: map[string]MirrorLimits{"a": on(30, 0)}, MaxSize: 100}},
		{name: "a blob without a use", unused: []store.UnusedBlob{{SHA256: strings.Repeat("f", 64), Size: 5}},
			limits: Limits{MaxSize: 100}, ends: "/f:no-use", dropped: "f"},
		{name: "removed mirror and mirror in off",
			uses:   []store.UseOfBlob{use("gone", "a", 10, 1), use("off", "b", 10, 1), use("a", "b", 10, 1)},
			limits: Limits{Mirrors: map[string]MirrorLimits{"off": {Mode: "off"}, "a": on(30, 0)}, MaxSize: 100},
			ends:   "gone/a:mirror-removed off/b:mirror-off", dropped: "a"},
		{name: "unused past max_unused, unless kept",
			uses: []store.UseOfBlob{use("a", "a", 10, 40), use("a", "b", 10, 10), pinned, use("k", "d", 10, 400)},
			limits: Limits{Mirrors: map[string]MirrorLimits{"a": on(30, 0), "k": {Mode: "keep",
				MaxUnused: time.Hour}}, MaxSize: 100},
			ends: "a/a:unused", dropped: "a"},
		{name: "a pin of the config file keeps its blob",
			uses: []store.UseOfBlob{use("a", "a", 10, 40)},
			limits: Limits{Mirrors: map[string]MirrorLimits{"a": on(30, 0)}, MaxSize: 100,
				Pinned: map[string]map[string]bool{"a": {strings.Repeat("a", 64): true}}}},
		{name: "global max_size, least recently used first, kept blobs count",
			uses: []store.UseOfBlob{use("a", "a", 40, 3), use("b", "a", 40, 1), use("a", "b", 40, 2), pinned,
				use("a", "d", 40, 9)},
			limits: Limits{Mirrors: map[string]MirrorLimits{"a": on(0, 0), "b": on(0, 0)}, MaxSize: 80},
			ends:   "a/d:max-size a/b:max-size", dropped: "bd"},
		{name: "free disk first, until both hold",
			uses:   []store.UseOfBlob{use("a", "a", 40, 1), use("a", "b", 40, 2), use("a", "d", 40, 3)},
			limits: Limits{Mirrors: map[string]MirrorLimits{"a": on(0, 0)}, MaxSize: 100, MinFree: 50, Free: 20},
			ends:   "a/d:free-disk", dropped: "d"},
		{name: "free disk counts the blobs that went before",
			uses:   []store.UseOfBlob{use("gone", "a", 40, 1), use("a", "b", 40, 2)},
			unused: []store.UnusedBlob{{SHA256: strings.Repeat("f", 64), Size: 5}},
			limits: Limits{Mirrors: map[string]MirrorLimits{"a": on(0, 0)}, MaxSize: 100, MinFree: 60, Free: 15},
			ends:   "/f:no-use gone/a:mirror-removed", dropped: "af"},
		{name: "a mirror over its own max_size",
			uses: []store.UseOfBlob{use("a", "a", 40, 1), use("a", "b", 40, 2), use("b", "b", 40, 1),
				use("a", "d", 40, 3), pinned},
			limits: Limits{Mirrors: map[string]MirrorLimits{"a": on(0, 50), "b": on(0, 0)}, MaxSize: 1000},
			ends:   "a/d:mirror-max-size a/b:mirror-max-size", dropped: "d"},
		{name: "a mirror in keep over its own max_size",
			uses:   []store.UseOfBlob{use("k", "a", 40, 1), use("k", "b", 40, 2)},
			limits: Limits{Mirrors: map[string]MirrorLimits{"k": {Mode: "keep", MaxSize: 10}}, MaxSize: 1000}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.limits.Now = planNow
			got, dropped := ends(MakePlan(tc.uses, tc.unused, tc.limits))
			if got != tc.ends || dropped != tc.dropped {
				t.Errorf("ends %q, dropped %q; want %q, %q", got, dropped, tc.ends, tc.dropped)
			}
		})
	}
}
