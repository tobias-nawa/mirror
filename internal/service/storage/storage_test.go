// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package storage

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
)

func TestGetStorage(t *testing.T) {
	f := newFixture(t)
	a := f.cached("npm-main", []byte("aaaa"), time.Time{})
	f.record("left-pad", "1.0.0", "left-pad-1.0.0.tgz", []byte("aaaa"))
	f.cached("pypi-main", []byte("bbbbbbbb"), start)
	if err := f.st.PutBlobUse(f.ctx, "gone", a, start, time.Time{}); err != nil {
		t.Fatal(err)
	}
	mode := "keep"
	f.settings.Types["npm"] = &config.TypeSettings{Cache: config.Cache{Mode: mode}}
	size := config.Size(2_000_000_000)
	f.settings.Mirrors["npm-main"].Cache.MaxSize = &size
	got, err := f.ops.GetStorage(f.ctx, f.status)
	if err != nil {
		t.Fatal(err)
	}
	if got.Node != "node-1" || got.Volume.SizeBytes <= 0 || got.Volume.MinFreeDisk != "10%" ||
		got.Cache != (CacheView{UsedBytes: 12, Blobs: 2, MaxSize: "50GB"}) || got.Scrub != (ScrubView{"7d", "32MB"}) ||
		got.Quarantine != (QuarantineUse{}) || got.MirrorsTruncated {
		t.Errorf("GetStorage = %+v", got)
	}
	want := "[{pypi-main on 8 1 50GB 0} {npm-main keep 4 1 2GB 0}]"
	if fmt.Sprint(got.Mirrors) != want {
		t.Errorf("mirrors %v, want %s", got.Mirrors, want)
	}
	if _, err := f.ops.GetStorage(f.ctx, f.nobody); code(err) != service.ProblemForbidden {
		t.Errorf("without the scope: %v", err)
	}
}

func TestGetStorageLimits(t *testing.T) {
	f := newFixture(t)
	for i := range maxMirrors + 1 {
		f.settings.Mirrors[fmt.Sprintf("m%03d", i)] = &config.Mirror{Type: "npm"}
	}
	f.settings.Mirrors["nil"] = nil
	pct := config.Percent(20)
	f.settings.Cache.MinFreeDisk, f.settings.Cache.MaxSize, f.settings.Cache.ScrubInterval = &pct, nil, nil
	got, err := f.ops.GetStorage(f.ctx, f.admin)
	if err != nil || len(got.Mirrors) != maxMirrors || !got.MirrorsTruncated || got.Volume.MinFreeDisk != "20%" ||
		got.Cache.MaxSize != "" || got.Scrub.Interval != "" {
		t.Errorf("GetStorage: %d mirrors, %v, %+v, %v", len(got.Mirrors), got.MirrorsTruncated, got.Volume, err)
	}
	if percentText(nil, 10) != "10%" {
		t.Error("percentText without a value")
	}
}

func TestGetStorageFailures(t *testing.T) {
	f := newFixture(t)
	f.ops = New(f.newAPIWithout())
	if _, err := f.ops.GetStorage(f.ctx, f.admin); code(err) != service.ProblemInternal ||
		!strings.Contains(f.logs.String(), "the storage folder is not open") {
		t.Errorf("without blobs: %v", err)
	}
	g := newFixture(t)
	_ = g.blobs.Close()
	if err := os.RemoveAll(g.dir); err != nil {
		t.Fatal(err)
	}
	if _, err := g.ops.GetStorage(g.ctx, g.admin); code(err) != service.ProblemInternal {
		t.Errorf("a removed storage folder: %v", err)
	}
	h := newFixture(t)
	_ = h.st.Close()
	if _, err := h.ops.GetStorage(h.ctx, h.admin); code(err) != service.ProblemInternal {
		t.Errorf("a closed database: %v", err)
	}
}

func TestListBlobs(t *testing.T) {
	f := newFixture(t)
	small := f.cached("npm-main", []byte("a"), start.Add(time.Hour))
	mid := f.cached("npm-main", []byte("bbb"), time.Time{})
	big := f.cached("pypi-main", []byte("ccccc"), start)
	f.record("left-pad", "1.0.0", "f.tgz", []byte("bbb"))
	list := func(raw string) string {
		t.Helper()
		var out []string
		for q := raw; ; {
			p, err := f.ops.ListBlobs(f.ctx, f.admin, f.query(q, BlobParams))
			if err != nil {
				return code(err)
			}
			for _, b := range p.Items {
				out = append(out, b.SHA256[:4])
			}
			if p.Next == "" {
				return strings.Join(out, " ")
			}
			q = joinQuery(raw, "cursor="+p.Next)
		}
	}
	short := func(sums ...string) string {
		var out []string
		for _, s := range sums {
			out = append(out, s[:4])
		}
		return strings.Join(out, " ")
	}
	cases := []struct{ raw, want string }{
		{"limit=1", short(big, mid, small)},
		{"sort=size&limit=2", short(small, mid, big)},
		{"sort=-last_served_at&limit=1", short(small, big, mid)},
		{"sort=last_served_at", short(mid, big, small)},
		{"mirror=pypi-main", short(big)},
		{"package=left-pad", short(mid)},
		{"pinned=true", ""},
		{"pinned=false&limit=2", short(big, mid, small)},
		{"mirror=Bad", service.ProblemInvalidRequest},
		{"package=" + strings.Repeat("p", 2000), service.ProblemInvalidRequest},
		{"pinned=yes", service.ProblemInvalidRequest},
		{"sort=name", service.ProblemInvalidRequest},
		{"limit=0", service.ProblemInvalidRequest},
		{"cursor=x", service.ProblemInvalidRequest},
	}
	for _, c := range cases {
		if got := list(c.raw); got != c.want {
			t.Errorf("%s: %q, want %q", c.raw, got, c.want)
		}
	}
	if _, err := f.ops.ListBlobs(f.ctx, f.nobody, f.query("", BlobParams)); code(err) != service.ProblemForbidden {
		t.Errorf("without the scope: %v", err)
	}
	_ = f.st.Close()
	if _, err := f.ops.ListBlobs(f.ctx, f.admin, f.query("", BlobParams)); code(err) != service.ProblemInternal {
		t.Errorf("a closed database: %v", err)
	}
}

func joinQuery(a, b string) string {
	if a == "" {
		return b
	}
	return a + "&" + b
}

// TestListBlobsForgedCursor: a cursor of the right binding whose position is no number and sha256 is refused.
func TestListBlobsForgedCursor(t *testing.T) {
	f := newFixture(t)
	f.cached("npm-main", []byte("a"), time.Time{})
	f.cached("npm-main", []byte("b"), time.Time{})
	p, err := f.ops.ListBlobs(f.ctx, f.admin, f.query("limit=1", BlobParams))
	if err != nil || p.Next == "" {
		t.Fatalf("first page: %v", err)
	}
	q := f.query("limit=1", BlobParams)
	page, err := q.Page(service.MaxPageSize, "blobs||||-size")
	if err != nil {
		t.Fatal(err)
	}
	for _, forged := range []string{page.Cursor("x", strings.Repeat("a", 64)), page.Cursor("1", "x")} {
		_, err := f.ops.ListBlobs(f.ctx, f.admin, f.query("limit=1&cursor="+forged, BlobParams))
		if code(err) != service.ProblemInvalidRequest {
			t.Errorf("forged cursor: %v", err)
		}
	}
}

func TestListBlobUses(t *testing.T) {
	f := newFixture(t)
	data := []byte("shared")
	sum := f.cached("npm-main", data, start)
	if err := f.st.PutBlobUse(f.ctx, "pypi-main", sum, start, time.Time{}); err != nil {
		t.Fatal(err)
	}
	f.record("left-pad", "1.0.0", "a.tgz", data)
	f.record("left-pad", "1.0.1", "b.tgz", data)
	p, err := f.ops.ListBlobUses(f.ctx, f.admin, sum, f.query("limit=3", BlobUseParams))
	if err != nil || len(p.Items) != 3 || p.Next == "" || p.Items[0] != (BlobUseView{Mirror: "npm-main",
		Package: "left-pad", Version: "1.0.0", File: "a.tgz", LastServed: timeText(start)}) {
		t.Fatalf("first page: %+v, %v", p, err)
	}
	p, err = f.ops.ListBlobUses(f.ctx, f.admin, sum, f.query("limit=3&cursor="+p.Next, BlobUseParams))
	if err != nil || len(p.Items) != 1 || p.Items[0].LastServed != "" || p.Next != "" {
		t.Errorf("second page: %+v, %v", p, err)
	}
	cases := []struct{ name, sum, raw, want string }{
		{"bad name", "ABC", "", service.ProblemNotFound},
		{"unknown", strings.Repeat("e", 64), "", service.ProblemNotFound},
		{"bad limit", sum, "limit=0", service.ProblemInvalidRequest},
	}
	for _, c := range cases {
		if _, err := f.ops.ListBlobUses(f.ctx, f.admin, c.sum, f.query(c.raw, BlobUseParams)); code(err) != c.want {
			t.Errorf("%s: %v, want %s", c.name, err, c.want)
		}
	}
	if _, err := f.ops.ListBlobUses(f.ctx, f.nobody, sum, f.query("", BlobUseParams)); code(err) !=
		service.ProblemForbidden {
		t.Errorf("without the scope: %v", err)
	}
	_ = f.st.Close()
	if _, err := f.ops.ListBlobUses(f.ctx, f.admin, sum, f.query("", BlobUseParams)); code(err) !=
		service.ProblemInternal {
		t.Errorf("a closed database: %v", err)
	}
}

// forged returns a cursor of the list with binding at the position key, id: one that the list did not make.
func forged(t *testing.T, binding, key, id string) string {
	t.Helper()
	q, err := service.ParseQuery("")
	if err != nil {
		t.Fatal(err)
	}
	page, err := q.Page(service.MaxPageSize, binding)
	if err != nil {
		t.Fatal(err)
	}
	return page.Cursor(key, id)
}

// TestForgedCursors: a cursor with the binding of the list but a position the list never makes is
// invalid-request.
func TestForgedCursors(t *testing.T) {
	f := newFixture(t)
	sum := f.cached("npm-main", []byte("shared"), start)
	uses := "blob-uses|" + sum
	for _, c := range []struct{ name, key, id string }{
		{"id not a number", "npm-main", "x"}, {"id zero", "npm-main", "0"}, {"bad mirror", "Bad", "1"},
	} {
		raw := "cursor=" + forged(t, uses, c.key, c.id)
		if _, err := f.ops.ListBlobUses(f.ctx, f.admin, sum, f.query(raw, BlobUseParams)); code(err) !=
			service.ProblemInvalidRequest {
			t.Errorf("uses, %s: %v", c.name, err)
		}
	}
	list := strings.Join([]string{"quarantine", "", "", "", "-quarantined_at"}, "|")
	for _, c := range []struct{ name, key, id string }{
		{"time not a number", "x", sum}, {"time below zero", "-1", sum}, {"id not a sha256", "1", "x"},
	} {
		raw := "cursor=" + forged(t, list, c.key, c.id)
		if _, err := f.ops.ListQuarantined(f.ctx, f.admin, f.query(raw, QuarantineParams)); code(err) !=
			service.ProblemInvalidRequest {
			t.Errorf("quarantine, %s: %v", c.name, err)
		}
	}
}

// TestQuarantineMirrorFilter: the filter by mirror finds a file whose blob more mirrors use than a file lists.
func TestQuarantineMirrorFilter(t *testing.T) {
	f := newFixture(t)
	data := []byte("popular")
	sum := f.quarantined("popular", data)
	if err := f.st.PutBlob(f.ctx, sum, int64(len(data)), start); err != nil {
		t.Fatal(err)
	}
	for i := range 101 {
		if err := f.st.PutBlobUse(f.ctx, fmt.Sprintf("m%03d", i), sum, start, time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	p, err := f.ops.ListQuarantined(f.ctx, f.admin, f.query("mirror=m100", QuarantineParams))
	if err != nil || len(p.Items) != 1 || p.Items[0].SHA256 != sum || len(p.Items[0].Mirrors) != 100 {
		t.Errorf("the 101st mirror: %+v, %v", p, err)
	}
}
