// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package cache

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"math"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/store"
)

// evictFixture is a node with a database, a storage folder, an audit log, and the settings of a cleanup run.
type evictFixture struct {
	t     *testing.T
	ctx   context.Context
	st    *store.Store
	blobs *blob.Store
	log   *audit.Log
	uses  *Uses
	vol   *fakeBlobs
	s     *config.Settings
	ev    *Evictor
}

// fakeBlobs is the storage folder with a volume and a removal that a test sets.
type fakeBlobs struct {
	*blob.Store
	volume    blob.Volume
	volumeErr error
	removeErr error
}

func (f *fakeBlobs) Volume() (blob.Volume, error) { return f.volume, f.volumeErr }

func (f *fakeBlobs) Remove(d blob.Digest) error {
	if f.removeErr != nil {
		return f.removeErr
	}
	return f.Store.Remove(d)
}

const testFile = `version = 1

[cache]
max_size = "50GB"

[mirrors.npm-main]
type = "npm"
upstream = "https://registry.npmjs.org/"

[mirrors.npm-other]
type = "npm"
upstream = "https://registry.example/"

[[pins]]
mirror = "npm-other"
package = "pinned-in-file"
`

func newEvictFixture(t *testing.T) *evictFixture {
	t.Helper()
	f := &evictFixture{t: t, ctx: context.Background()}
	dir := t.TempDir()
	key := filepath.Join(dir, "database.key")
	if err := store.CreateKey(key); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "db", "mirror.db"), key, store.Options{Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	f.st = st
	if f.log, err = audit.New(f.ctx, st, "node-1"); err != nil {
		t.Fatal(err)
	}
	if f.blobs, err = blob.Open(filepath.Join(dir, "storage")); err != nil {
		t.Fatal(err)
	}
	if f.s, err = config.Load("mirror.toml", []byte(testFile)); err != nil {
		t.Fatal(err)
	}
	f.vol = &fakeBlobs{Store: f.blobs, volume: blob.Volume{Size: 1000, Free: 900}}
	f.uses = New(st, func() time.Time { return planNow })
	f.ev = NewEvictor(EvictorOptions{Store: st, Blobs: f.vol, Log: f.log, Uses: f.uses,
		Settings: func() *config.Settings { return f.s }, Now: func() time.Time { return planNow }})
	return f
}

// put stores content as a blob that mirror uses, last served days before planNow, and returns its sha256.
func (f *evictFixture) put(mirror, content string, days int) string {
	f.t.Helper()
	sum := sha256.Sum256([]byte(content))
	d, _, err := f.blobs.Write(bytes.NewReader([]byte(content)), blob.WriteOptions{MaxSize: 1 << 20, Expect: d32(sum)})
	if err != nil {
		f.t.Fatal(err)
	}
	b := store.BlobServe{Mirror: mirror, SHA256: d.String(), Size: int64(len(content)),
		At: planNow.Add(-time.Duration(days) * 24 * time.Hour)}
	if err := f.st.RecordStoredBlob(f.ctx, b); err != nil {
		f.t.Fatal(err)
	}
	return d.String()
}

func d32(sum [32]byte) blob.Digest {
	d, err := blob.ParseDigest(hex.EncodeToString(sum[:]))
	if err != nil {
		panic(err)
	}
	return d
}

// record writes a hash record of the file of sum as the version of an npm package.
func (f *evictFixture) record(sum, pkg, version string) {
	f.t.Helper()
	raw, err := hex.DecodeString(sum)
	if err != nil {
		f.t.Fatal(err)
	}
	r := store.HashRecord{HashKey: store.HashKey{Type: "npm", Package: pkg, Version: version, File: pkg + ".tgz"},
		Size: 1, TypeHashAlg: "sha512", TypeHash: "x", FirstSeen: planNow, Source: store.FromUpstream}
	copy(r.SHA256[:], raw)
	if err := f.st.WriteAgreed(f.ctx, func(a *store.Agreed) error { return a.PutHashRecord(f.ctx, r) }); err != nil {
		f.t.Fatal(err)
	}
}

// present reports whether the file of sum is in the storage folder and its row in the database.
func (f *evictFixture) present(sum string) (file, row bool) {
	f.t.Helper()
	d, err := blob.ParseDigest(sum)
	if err != nil {
		f.t.Fatal(err)
	}
	if h, err := f.blobs.Open(f.ctx, d); err == nil {
		file = true
		_ = h.Close()
	}
	_, err = f.st.BlobOf(f.ctx, sum)
	return file, err == nil
}

// entries returns the cache.evict entries as mirror/reason/file, newest first.
func (f *evictFixture) entries() []string {
	f.t.Helper()
	p, err := f.log.Query(f.ctx, audit.Filter{Kind: audit.CacheEvict}, audit.Cursor{}, 0)
	if err != nil {
		f.t.Fatal(err)
	}
	var out []string
	for _, e := range p.Entries {
		d := string(e.Details)
		reason := d[strings.Index(d, `"reason","value":"`)+18:]
		out = append(out, e.Mirror+"/"+reason[:strings.Index(reason, `"`)]+"/"+e.Actor)
	}
	return out
}

// TestRunEvicts: a run ends the use unused past max_unused and removes its file and row with an audit log entry;
// the hash record stays, a blob that a pin of the file names stays, and a file in quarantine is not in the cache,
// so no run touches it. The pins of the database are read with the uses (internal/store, TestUsesOfBlobs).
func TestRunEvicts(t *testing.T) {
	f := newEvictFixture(t)
	old := f.put("npm-main", "old", 100)
	fresh := f.put("npm-main", "fresh", 1)
	filePin := f.put("npm-other", "pinned by the file", 100)
	f.record(filePin, "pinned-in-file", "1.0.0")
	f.record(old, "evicted", "1.0.0")
	q := f.put("npm-main", "quarantined", 100)
	qd, _ := blob.ParseDigest(q)
	if _, err := f.blobs.Quarantine(f.ctx, qd); err != nil {
		t.Fatal(err)
	}
	if err := f.st.MarkBlobAbsent(f.ctx, q); err != nil {
		t.Fatal(err)
	}
	res, err := f.ev.Run(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Removed != 1 || res.Ended != 1 || res.Bytes[ReasonUnused] != 3 {
		t.Errorf("result %+v", res)
	}
	for sum, want := range map[string]bool{old: false, fresh: true, filePin: true} {
		if file, row := f.present(sum); file != want || row != want {
			t.Errorf("blob %s: file %v, row %v; want %v", sum[:8], file, row, want)
		}
	}
	if _, err := f.st.HashRecord(f.ctx, store.HashKey{Type: "npm", Package: "evicted", Version: "1.0.0",
		File: "evicted.tgz"}); err != nil {
		t.Errorf("hash record of the evicted blob: %v", err)
	}
	if got := f.entries(); len(got) != 1 || got[0] != "npm-main/unused/system" {
		t.Errorf("entries %v", got)
	}
	if in, err := f.blobs.InQuarantine(qd); err != nil || !in {
		t.Errorf("the file in quarantine: %v, %v", in, err)
	}
}

// TestRunSkipsAHeldBlob: a blob with an open File is left as it is, without an entry, and the next run evicts it.
func TestRunSkipsAHeldBlob(t *testing.T) {
	f := newEvictFixture(t)
	sum := f.put("gone", "sent now", 1)
	d, _ := blob.ParseDigest(sum)
	h, err := f.blobs.Open(f.ctx, d)
	if err != nil {
		t.Fatal(err)
	}
	res, err := f.ev.Run(f.ctx)
	if err != nil || res.Held != 1 || res.Removed != 0 || len(f.entries()) != 0 {
		t.Fatalf("run with a held blob: %+v, %v, entries %v", res, err, f.entries())
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	f.uses.Served("gone", sum, 8)
	res, err = f.ev.Run(f.ctx)
	if err != nil || res.Removed != 1 || res.Bytes[ReasonMirrorRemoved] != 8 {
		t.Fatalf("second run: %+v, %v", res, err)
	}
	if file, row := f.present(sum); file || row {
		t.Errorf("blob after the second run: file %v, row %v", file, row)
	}
	// The serve that waited was written before the run, and is not written again after it.
	if _, err := f.uses.Flush(f.ctx); err != nil {
		t.Fatal(err)
	}
	if _, row := f.present(sum); row {
		t.Error("a flush after the eviction recorded the blob again")
	}
}

// TestRunKeepsABlobOfAnotherMirror: the use of a removed mirror ends, and the file stays for the other mirror.
func TestRunKeepsABlobOfAnotherMirror(t *testing.T) {
	f := newEvictFixture(t)
	sum := f.put("gone", "shared", 1)
	f.put("npm-main", "shared", 1)
	res, err := f.ev.Run(f.ctx)
	if err != nil || res.Ended != 1 || res.Removed != 0 {
		t.Fatalf("run: %+v, %v", res, err)
	}
	if file, row := f.present(sum); !file || !row {
		t.Errorf("shared blob: file %v, row %v", file, row)
	}
	if got := f.entries(); len(got) != 1 || got[0] != "gone/mirror-removed/system" {
		t.Errorf("entries %v", got)
	}
}

// TestRunFreesTheDisk: below cache.min_free_disk the least recently used blob goes first.
func TestRunFreesTheDisk(t *testing.T) {
	f := newEvictFixture(t)
	older := f.put("npm-main", "older", 3)
	newer := f.put("npm-main", "newer", 2)
	f.vol.volume = blob.Volume{Size: 1000, Free: 97}
	res, err := f.ev.Run(f.ctx)
	if err != nil || res.Removed != 1 || res.Bytes[ReasonFreeDisk] != 5 {
		t.Fatalf("run: %+v, %v", res, err)
	}
	if file, _ := f.present(older); file {
		t.Error("the older blob stayed")
	}
	if file, _ := f.present(newer); !file {
		t.Error("the newer blob went")
	}
}

// TestRunFails: a run that cannot read the volume or the database evicts nothing; a file that cannot be removed
// leaves its row and writes no entry.
func TestRunFails(t *testing.T) {
	f := newEvictFixture(t)
	sum := f.put("gone", "kept on failure", 1)
	f.vol.volumeErr = errors.New("statfs failed")
	if _, err := f.ev.Run(f.ctx); err == nil || !strings.Contains(err.Error(), "free disk") {
		t.Errorf("run without the volume: %v", err)
	}
	f.vol.volumeErr = nil
	f.vol.removeErr = errors.New("permission denied")
	if _, err := f.ev.Run(f.ctx); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Errorf("run with a failed removal: %v", err)
	}
	if file, row := f.present(sum); !file || !row || len(f.entries()) != 0 {
		t.Errorf("after a failed removal: file %v, row %v, entries %v", file, row, f.entries())
	}
	f.vol.removeErr = fs.ErrNotExist
	if res, err := f.ev.Run(f.ctx); err != nil || res.Removed != 1 {
		t.Errorf("run with a file that is gone already: %+v, %v", res, err)
	}
	if err := f.st.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.ev.Run(f.ctx); err == nil {
		t.Error("run on a closed database passed")
	}
}

// TestLimitsOf: a mirror takes its own mode and max_unused, else the global ones, and has a max_size only of its
// own.
func TestLimitsOf(t *testing.T) {
	day := 24 * time.Hour
	size, unused := config.Size(10), 2*day
	s := &config.Settings{Cache: config.Cache{Mode: "on", MaxUnused: &unused}, Mirrors: map[string]*config.Mirror{
		"own":    {Cache: config.Cache{Mode: "keep", MaxSize: &size, MaxUnused: &day}},
		"global": {},
	}}
	l := LimitsOf(s)
	if l.MaxSize != math.MaxInt64 || l.Mirrors["own"] != (MirrorLimits{"keep", 10, day}) ||
		l.Mirrors["global"] != (MirrorLimits{"on", 0, 2 * day}) {
		t.Errorf("limits %+v", l)
	}
}

// TestLoop runs a cleanup run each interval until the context ends, and hands a failed run to onErr.
func TestLoop(t *testing.T) {
	f := newEvictFixture(t)
	f.vol.volumeErr = errors.New("statfs failed")
	ctx, cancel := context.WithCancel(f.ctx)
	errs := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		f.ev.Loop(ctx, time.Millisecond, func(err error) {
			select {
			case errs <- err:
			default:
			}
		})
		close(done)
	}()
	if err := <-errs; err == nil {
		t.Error("onErr got nil")
	}
	cancel()
	<-done
}
