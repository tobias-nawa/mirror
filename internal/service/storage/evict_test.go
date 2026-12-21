// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package storage

import (
	"bytes"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

// stored writes data as a blob of this node that mirror uses, file and row, and returns its name.
func (f *fixture) stored(mirror string, data []byte) string {
	f.t.Helper()
	d, err := blob.ParseDigest(sumOf(data))
	if err != nil {
		f.t.Fatal(err)
	}
	if _, _, err := f.blobs.Write(bytes.NewReader(data), blob.WriteOptions{MaxSize: 1 << 20, Expect: d}); err != nil {
		f.t.Fatal(err)
	}
	return f.cached(mirror, data, start)
}

// TestEvictBlob: the blob goes with its uses and an entry as the caller; a second call gets not-found, and the
// hash record stays.
func TestEvictBlob(t *testing.T) {
	f := newFixture(t)
	data := []byte("evicted")
	sum := f.stored("npm-main", data)
	f.record("left-pad", "1.0.0", "left-pad-1.0.0.tgz", data)
	if err := f.ops.EvictBlob(f.ctx, f.admin, sum); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.BlobOf(f.ctx, sum); err == nil {
		t.Error("the row of the blob stayed")
	}
	if e := f.lastAudit(); e.Kind != "cache.evict" || e.Mirror != "npm-main" || !strings.HasPrefix(e.Actor, "token:") ||
		e.Port != "admin" || e.Address != "192.0.2.1" {
		t.Errorf("entry %+v", e)
	}
	if _, err := f.st.HashRecord(f.ctx, store.HashKey{Type: "npm", Package: "left-pad", Version: "1.0.0",
		File: "left-pad-1.0.0.tgz"}); err != nil {
		t.Errorf("hash record: %v", err)
	}
	if err := f.ops.EvictBlob(f.ctx, f.admin, sum); code(err) != service.ProblemNotFound {
		t.Errorf("second call: %v", err)
	}
}

// TestEvictBlobRefuses: the scope, a name of another form, a node without a storage folder, a pin, and a blob that
// is being sent.
func TestEvictBlobRefuses(t *testing.T) {
	f := newFixture(t)
	data := []byte("pinned")
	pinned := f.stored("npm-main", data)
	f.record("left-pad", "1.0.0", "left-pad-1.0.0.tgz", data)
	f.settings.Pins = []config.Pin{{Mirror: "npm-main", Package: "left-pad"}}
	held := f.stored("npm-main", []byte("held"))
	d, _ := blob.ParseDigest(held)
	h, err := f.blobs.Open(f.ctx, d)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = h.Close() }()
	without := New(f.newAPIWithout())
	for name, c := range map[string]struct {
		err  error
		code string
	}{
		"scope":             {f.ops.EvictBlob(f.ctx, f.status, pinned), service.ProblemForbidden},
		"name":              {f.ops.EvictBlob(f.ctx, f.admin, "../x"), service.ProblemNotFound},
		"no storage folder": {without.EvictBlob(f.ctx, f.admin, pinned), service.ProblemNotFound},
		"pinned":            {f.ops.EvictBlob(f.ctx, f.admin, pinned), service.ProblemPinned},
		"held":              {f.ops.EvictBlob(f.ctx, f.admin, held), service.ProblemWrongState},
	} {
		if code(c.err) != c.code {
			t.Errorf("%s: %v, want %s", name, c.err, c.code)
		}
	}
	if file, err := f.blobs.Open(f.ctx, d); err != nil {
		t.Errorf("the held blob: %v", err)
	} else {
		_ = file.Close()
	}
}

// TestEvictBlobFails: a closed database is internal.
func TestEvictBlobFails(t *testing.T) {
	f := newFixture(t)
	sum := f.stored("npm-main", []byte("x"))
	if err := f.st.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.ops.EvictBlob(f.ctx, f.admin, sum); code(err) != service.ProblemInternal {
		t.Errorf("closed database: %v", err)
	}
}
