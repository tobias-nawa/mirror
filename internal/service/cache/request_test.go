// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package cache

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/store"
)

// request is a Request of f as the user 7.
func (f *evictFixture) request(mirror string, sums ...string) Request {
	return Request{Mirror: mirror, Sums: sums,
		Change: func(fn func(*store.Agreed) error) error { return f.st.WriteAgreed(f.ctx, fn) },
		Entry: func(tx *store.Agreed, ev audit.Event) error {
			ev.Actor, ev.Port = audit.User(7), audit.AdminPort
			_, err := f.log.Append(f.ctx, tx.AuditLog(), ev)
			return err
		}}
}

// TestEvict: a request ends every use of a blob and removes it, with an entry per use as the person who asked; a
// request for one mirror ends only its use.
func TestEvict(t *testing.T) {
	f := newEvictFixture(t)
	shared := f.put("npm-main", "shared", 1)
	f.put("npm-other", "shared", 1)
	ends, err := f.ev.Evict(f.ctx, f.request("npm-other", shared))
	if err != nil || len(ends.Ends) != 1 {
		t.Fatalf("Evict of one mirror: %v, %v", ends, err)
	}
	if file, row := f.present(shared); !file || !row {
		t.Errorf("after the end of one use: file %v, row %v", file, row)
	}
	f.uses.Served("npm-main", shared, 6)
	if ends, err = f.ev.Evict(f.ctx, f.request("", shared)); err != nil || len(ends.Ends) != 1 {
		t.Fatalf("Evict: %v, %v", ends, err)
	}
	if file, row := f.present(shared); file || row {
		t.Errorf("after the eviction: file %v, row %v", file, row)
	}
	if _, err := f.uses.Flush(f.ctx); err != nil {
		t.Fatal(err)
	}
	if _, row := f.present(shared); row {
		t.Error("a serve that waited recorded the blob again")
	}
	if got := f.entries(); strings.Join(got, " ") != "npm-main/request/user:7 npm-other/request/user:7" {
		t.Errorf("entries %v", got)
	}
}

// TestEvictABlobWithoutAUse: a blob that no mirror uses goes with an entry that names no mirror.
func TestEvictABlobWithoutAUse(t *testing.T) {
	f := newEvictFixture(t)
	lone := f.put("npm-main", "lone", 1)
	if err := f.st.WriteAgreed(f.ctx, func(a *store.Agreed) error {
		_, err := a.AuditLog().Cache().EndUse(f.ctx, "npm-main", lone)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if ends, err := f.ev.Evict(f.ctx, f.request("", lone)); err != nil || len(ends.Ends) != 1 ||
		ends.Ends[0].Mirror != "" {
		t.Errorf("Evict of a blob without a use: %v, %v", ends, err)
	}
}

// TestEvictRefuses: a pin, a blob that is being sent, and a blob that is not there each refuse the request and
// change nothing.
func TestEvictRefuses(t *testing.T) {
	f := newEvictFixture(t)
	pinned := f.put("npm-other", "pinned by the file", 1)
	f.record(pinned, "pinned-in-file", "1.0.0")
	if _, err := f.ev.Evict(f.ctx, f.request("", pinned)); !errors.Is(err, ErrPinned) ||
		!strings.Contains(err.Error(), "npm-other") {
		t.Errorf("Evict of a pinned blob: %v", err)
	}
	held := f.put("npm-main", "held", 1)
	d, _ := blob.ParseDigest(held)
	h, err := f.blobs.Open(f.ctx, d)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = h.Close() }()
	if _, err := f.ev.Evict(f.ctx, f.request("", held)); !errors.Is(err, ErrBusy) {
		t.Errorf("Evict of a held blob: %v", err)
	}
	if file, row := f.present(held); !file || !row {
		t.Errorf("held blob: file %v, row %v", file, row)
	}
	for name, r := range map[string]Request{
		"no blob":          f.request(""),
		"unknown blob":     f.request("", strings.Repeat("0", 64)),
		"other mirror":     f.request("npm-other", held),
		"pinned elsewhere": f.request("npm-main", pinned),
	} {
		if _, err := f.ev.Evict(f.ctx, r); !errors.Is(err, ErrNoBlob) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got := f.entries(); len(got) != 0 {
		t.Errorf("entries %v", got)
	}
}

// TestEvictForgetsTheUse: a serve after the end of a use records the use again, also within Step of the last
// serve, as the blob stays for another mirror.
func TestEvictForgetsTheUse(t *testing.T) {
	f := newEvictFixture(t)
	shared := f.put("npm-main", "shared", 1)
	f.put("npm-other", "shared", 1)
	f.uses.Served("npm-other", shared, 6)
	if _, err := f.uses.Flush(f.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := f.ev.Evict(f.ctx, f.request("npm-other", shared)); err != nil {
		t.Fatal(err)
	}
	f.uses.Served("npm-other", shared, 6)
	if _, err := f.uses.Flush(f.ctx); err != nil {
		t.Fatal(err)
	}
	uses, err := f.st.UsesOfBlobs(f.ctx, shared)
	if err != nil || len(uses) != 2 {
		t.Errorf("uses after a serve: %+v, %v", uses, err)
	}
}

// TestEvictPartlyHeld: a blob of a package that is being sent stays as it was, with its row and its file, while
// the other blob of the package goes; the result counts both.
func TestEvictPartlyHeld(t *testing.T) {
	f := newEvictFixture(t)
	gone := f.put("npm-main", "version one", 1)
	held := f.put("npm-main", "version two", 1)
	f.record(gone, "left-pad", "1.0.0")
	f.record(held, "left-pad", "2.0.0")
	d, _ := blob.ParseDigest(held)
	h, err := f.blobs.Open(f.ctx, d)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = h.Close() }()
	got, err := f.ev.EvictPackage(f.ctx, "left-pad", "", f.request("npm-main"))
	if err != nil || len(got.Ends) != 1 || got.Ends[0].SHA256 != gone || got.Held != 1 || got.Bytes() != 11 {
		t.Fatalf("EvictPackage: %+v, %v", got, err)
	}
	if file, row := f.present(gone); file || row {
		t.Errorf("evicted blob: file %v, row %v", file, row)
	}
	if file, row := f.present(held); !file || !row {
		t.Errorf("held blob: file %v, row %v", file, row)
	}
	if got := f.entries(); len(got) != 1 {
		t.Errorf("entries %v", got)
	}
}

// TestEvictFails: a failed entry rolls the request back; a closed database refuses it.
func TestEvictFails(t *testing.T) {
	f := newEvictFixture(t)
	sum := f.put("npm-main", "kept", 1)
	r := f.request("", sum)
	r.Entry = func(*store.Agreed, audit.Event) error { return errors.New("audit log full") }
	if _, err := f.ev.Evict(f.ctx, r); err == nil || !strings.Contains(err.Error(), "audit log full") {
		t.Errorf("Evict with a failed entry: %v", err)
	}
	if file, row := f.present(sum); !file || !row {
		t.Errorf("after the rollback: file %v, row %v", file, row)
	}
	r = f.request("", sum)
	r.Change = func(func(*store.Agreed) error) error { return errors.New("database locked") }
	if _, err := f.ev.Evict(f.ctx, r); err == nil {
		t.Error("Evict with a failed transaction passed")
	}
	if err := f.st.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.ev.Evict(f.ctx, f.request("", sum)); err == nil {
		t.Error("Evict on a closed database passed")
	}
}

// addPin pins the npm package pkg on the mirror in the database.
func (f *evictFixture) addPin(mirror, pkg string) {
	f.t.Helper()
	err := f.st.WriteAgreed(f.ctx, func(a *store.Agreed) error {
		_, err := a.AddPin(f.ctx, store.Pin{Mirror: mirror, Type: "npm", Package: pkg, PinnedBy: "user:7",
			PinnedAt: planNow})
		return err
	})
	if err != nil {
		f.t.Fatal(err)
	}
}

// TestPinAddedDuringAnEviction: a pin added after a cleanup run or a request read the uses keeps the blob, as each
// blob's transaction reads the pins again.
func TestPinAddedDuringAnEviction(t *testing.T) {
	f := newEvictFixture(t)
	old := f.put("npm-main", "old and unused", 100)
	f.record(old, "left-pad", "1.0.0")
	pinned := false
	f.ev.o.Now = func() time.Time {
		// plan reads the time after the uses and the pins: the pin comes in between plan and apply.
		if !pinned {
			pinned = true
			f.addPin("npm-main", "left-pad")
		}
		return planNow
	}
	res, err := f.ev.Run(f.ctx)
	if err != nil || res.Pinned != 1 || res.Removed != 0 {
		t.Errorf("Run: %+v, %v", res, err)
	}
	if file, row := f.present(old); !file || !row {
		t.Errorf("after the run: file %v, row %v", file, row)
	}
	other := f.put("npm-main", "requested", 1)
	f.record(other, "right-pad", "1.0.0")
	r := f.request("npm-main", other)
	change := r.Change
	r.Change = func(fn func(*store.Agreed) error) error {
		f.addPin("npm-main", "right-pad")
		return change(fn)
	}
	if _, err := f.ev.Evict(f.ctx, r); !errors.Is(err, ErrPinned) {
		t.Errorf("Evict: %v", err)
	}
	if file, row := f.present(other); !file || !row {
		t.Errorf("after the request: file %v, row %v", file, row)
	}
	if got := f.entries(); len(got) != 0 {
		t.Errorf("entries %v", got)
	}
}
