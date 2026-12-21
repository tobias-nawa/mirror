// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/archive"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/store"
	"github.com/tobias-nawa/mirror/internal/upstream"
)

// failure is a download that did not end in a stored blob.
type failure struct {
	code, msg string
	// block is true for a decision of check 4, which the audit log records: hash-mismatch or hash-missing.
	block bool
	notes []audit.Note
}

// outcome is the result of one download, shared by every request that waited for it.
type outcome struct {
	digest blob.Digest
	fail   *failure
	// open opens the verified file for one request that waited: the stored blob, or the temp file that is served
	// without being stored. flights.do calls it for each request before the request stops waiting, and calls
	// release when the last one left, so the file stays until each one opened it.
	open    func(context.Context) (*blob.File, error)
	release func()
	// file and openErr are the result of open for one request.
	file    *blob.File
	openErr error
}

func fail(code, msg string) outcome { return outcome{fail: &failure{code: code, msg: msg}} }

// firstDownloadAlg names, per package type, the hash the record of a first download keeps next to its sha256, as
// the adapter would state it: for a Go module the h1 hash of the zip or of the go.mod file (decision 0042).
var firstDownloadAlg = map[string]func(path string) string{
	"go": func(path string) string {
		switch {
		case strings.HasSuffix(path, ".zip"):
			return algH1
		case strings.HasSuffix(path, ".mod"):
			return algH1Mod
		}
		return ""
	},
}

// download runs the write path of docs/concepts/09-storage-and-cache.md for one file: fetch into a temp file
// within the size limit, verify against every hash the upstream states and against the hash record, commit the
// blob, and write the hash record of a first download with its audit log entry in one transaction.
func (r *request) download(ctx context.Context, vf *versionFacts, ff *fileFacts) outcome {
	algs, tofu := r.algorithms(vf, ff)
	if len(algs) == 0 {
		return outcome{fail: &failure{code: codeHashMissing, block: true}}
	}
	hs, err := newHashers(algs)
	if err != nil {
		r.c.logger.Error("a hash cannot be computed", "mirror", r.m.name, "error", logErr(err))
		return outcome{fail: &failure{code: codeHashMissing, block: true}}
	}
	body, err := r.fetcher().Get(ctx, ff.f.Source, "")
	if err != nil {
		r.logUpstreamRefusal(err)
		ans := refuseError(r.req, err, ecosystem.CodeUpstreamUnavailable)
		return fail(ans.Code, ans.Message)
	}
	defer func() { _ = body.Close() }()
	t, err := r.c.blobs.CreateTemp()
	if err != nil {
		r.c.logger.Error("a temp file cannot be created", "error", logErr(err))
		return fail(codeStorageFull, msgStorage)
	}
	defer func() { _ = t.Discard() }()
	d, n, err := t.Fill(io.TeeReader(body, hs), r.m.maxArtifact)
	if err != nil {
		return r.fillFailure(ctx, err)
	}
	rec, out := r.verify(ctx, vf, ff, verified{t: t, hs: hs, d: d, n: n, tofu: tofu})
	if out.fail != nil {
		return out
	}
	out, stored := r.keep(ctx, t, d, n)
	if out.fail != nil {
		return out
	}
	defer func() {
		// A panic loses the outcome, and with it the release of the hold or the temp file: release here, and let
		// flights.run answer the panic.
		if v := recover(); v != nil {
			out.release()
			panic(v)
		}
	}()
	if ff.record == nil {
		if fout := r.writeRecord(ctx, rec, vf, ff); fout.fail != nil {
			out.release()
			return fout
		}
	}
	if stored {
		r.stored(ctx, d, n)
		r.c.storedAgain(ctx)
	}
	return out
}

// keep stores the verified temp file t, or makes it a file served without being stored when the cache limits
// cannot be met or the mirror is in off, and returns the outcome that opens it. A stored blob is held from before
// Commit until release, so no cleanup run removes it before the requests that waited opened it. A store that
// fails for lack of space serves the temp file that Commit left. stored reports a committed blob.
func (r *request) keep(ctx context.Context, t *blob.Temp, d blob.Digest, n int64) (out outcome, stored bool) {
	if r.room(ctx, d, n) {
		release := r.c.blobs.Hold(d)
		err := t.Commit(d)
		if err == nil {
			return outcome{digest: d, release: release,
				open: func(ctx context.Context) (*blob.File, error) { return r.c.blobs.Open(ctx, d) }}, true
		}
		release()
		r.c.logger.Error("a verified file cannot be stored", "mirror", r.m.name, "error", logErr(err))
		r.diskFull(ctx, err)
	}
	pass, err := t.Pass(d)
	if err != nil {
		if !errors.Is(err, blob.ErrTempState) {
			r.c.logger.Error("a verified file cannot be served", "mirror", r.m.name, "error", logErr(err))
		}
		return fail(codeStorageFull, msgStorage), false
	}
	return outcome{digest: d, release: pass.Close,
		open: func(context.Context) (*blob.File, error) { return pass.Open() }}, false
}

// stored records the blob and its use by this mirror, after the hash record (step 8 of the write path). A failed
// write is logged and does not fail the request: the blob is verified, and the serve that follows queues the use
// again.
//
// TODO(#240): record the size on disk, Temp.DiskSize, once the blobs of private upstreams are encrypted.
func (r *request) stored(ctx context.Context, d blob.Digest, n int64) {
	if err := r.c.uses.Stored(ctx, r.m.name, d.String(), n); err != nil {
		r.c.logger.Error("a stored blob cannot be recorded", "mirror", r.m.name, "error", logErr(err))
	}
}

// algorithms returns the hashes to compute: every stated one the core knows, or for a first download the one its
// record keeps.
func (r *request) algorithms(vf *versionFacts, ff *fileFacts) ([]string, bool) {
	var algs []string
	for _, h := range knownHashes(ff.f.Hashes) {
		algs = append(algs, h.Algorithm)
	}
	if len(algs) > 0 || !r.firstDownload(vf.v.Package) {
		return algs, false
	}
	algs = []string{algSHA256}
	if f := firstDownloadAlg[r.m.typ]; f != nil && f(ff.f.Path) != "" {
		algs = append(algs, f(ff.f.Path))
	}
	return algs, true
}

// fillFailure maps an error of the download into the temp file.
func (r *request) fillFailure(ctx context.Context, err error) outcome {
	var tooLarge *upstream.TooLargeError
	switch {
	case errors.Is(err, blob.ErrTooLarge), errors.As(err, &tooLarge):
		return fail(ecosystem.CodeSizeLimit, fmt.Sprintf("the file is larger than the size limit of %d bytes",
			r.m.maxArtifact))
	case blob.DiskFull(err):
		r.diskFull(ctx, err)
		return fail(codeStorageFull, msgStorage)
	case ctx.Err() != nil:
		return fail(ecosystem.CodeUpstreamUnavailable, "the download did not end in time; retry later")
	}
	r.c.logger.Info("a download failed", "mirror", r.m.name, "error", logErr(err))
	return fail(ecosystem.CodeUpstreamUnavailable, "the download from the upstream failed; retry later")
}

// verified is a filled temp file with its hashes.
type verified struct {
	t    *blob.Temp
	hs   *hashers
	d    blob.Digest
	n    int64
	tofu bool
}

// verify compares the bytes with every stated hash (download-mismatch when one differs) and with the hash record
// (hash-mismatch). It returns the record the bytes make.
func (r *request) verify(ctx context.Context, vf *versionFacts, ff *fileFacts, v verified) (store.HashRecord,
	outcome) {
	sr, err := v.t.Reader()
	if err != nil {
		return store.HashRecord{}, fail(codeStorageFull, msgStorage)
	}
	got, err := v.hs.values(ctx, sr, v.n, v.d, goFile{module: vf.v.Package, version: vf.v.Version}, r.c.lim.Archive)
	if err != nil {
		return store.HashRecord{}, archiveFailure(err)
	}
	for _, h := range knownHashes(ff.f.Hashes) {
		if !sameValue(h.Algorithm, h.Value, got[h.Algorithm]) {
			return store.HashRecord{}, fail(codeDownloadMismatch, "the downloaded file differs from the hash the "+
				"upstream states, so mirror discarded it; retry later")
		}
	}
	rec := store.HashRecord{HashKey: r.hashKey(vf.v, ff.f.Path), Size: v.n, FirstSeen: r.now,
		Source: store.FromUpstream}
	copy(rec.SHA256[:], v.d.Bytes())
	rec.TypeHashAlg, rec.TypeHash = typeHash(ff.f.Hashes)
	if v.tofu {
		rec.Source = store.FromFirstDownload
		for alg, value := range got {
			if alg != algSHA256 {
				rec.TypeHashAlg, rec.TypeHash = recordAlg(alg), value
			}
		}
	}
	if ff.record != nil && !sameRecord(*ff.record, rec) {
		return store.HashRecord{}, mismatch(*ff.record, rec)
	}
	return rec, outcome{}
}

// archiveFailure maps an error of the read inside an archive: a file over a limit is size-limit, and a file that
// is not a valid archive of its type is download-invalid; download-mismatch is only for a hash that differs.
func archiveFailure(err error) outcome {
	var le *archive.LimitError
	if errors.As(err, &le) {
		return fail(ecosystem.CodeSizeLimit, "the archive is over a limit of mirror: "+le.Limit)
	}
	return fail(codeDownloadInvalid, "the downloaded file is not a valid archive of its package type, so mirror "+
		"discarded it")
}

// sameRecord compares the bytes of a download with a hash record: the sha256, the size, and the type hash when
// both name the same algorithm.
func sameRecord(stored, got store.HashRecord) bool {
	if stored.SHA256 != got.SHA256 || stored.Size != got.Size {
		return false
	}
	return stored.TypeHashAlg == "" || stored.TypeHashAlg != got.TypeHashAlg || stored.TypeHash == got.TypeHash
}

func mismatch(stored, got store.HashRecord) outcome {
	return outcome{fail: &failure{code: codeHashMismatch, block: true, notes: []audit.Note{
		{Name: "expected-sha256", Value: fmt.Sprintf("%x", stored.SHA256)},
		{Name: "received-sha256", Value: fmt.Sprintf("%x", got.SHA256)},
	}}}
}

// writeRecord writes the hash record of a first download and its audit log entry in one transaction. A record
// another request wrote in between must be the same, or the file is a hash-mismatch.
func (r *request) writeRecord(ctx context.Context, rec store.HashRecord, vf *versionFacts, ff *fileFacts) outcome {
	s := vf.subject(ff)
	e := r.event(audit.PackageFirstDownload, s, "", []audit.Note{
		{Name: "sha256", Value: fmt.Sprintf("%x", rec.SHA256)},
		{Name: "source", Value: string(rec.Source)},
	})
	err := r.c.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		if err := a.PutHashRecord(ctx, rec); err != nil {
			return err
		}
		_, err := r.c.log.Append(ctx, a.AuditLog(), e)
		return err
	})
	var conflict *store.HashRecordConflict
	switch {
	case errors.As(err, &conflict):
		return mismatch(conflict.Stored, rec)
	case err != nil:
		r.c.logger.Error("the hash record cannot be written", "mirror", r.m.name, "error", logErr(err))
		return fail(codeAuditUnavailable, msgAuditUnavailable)
	}
	return outcome{digest: recordDigest(rec)}
}

// room reports whether the verified file d of n bytes is stored, or served without being stored because the cache
// limits cannot be met or the mirror is in off. A failed check stores it, as the node did before the check, and is
// logged.
func (r *request) room(ctx context.Context, d blob.Digest, n int64) bool {
	ok, full, err := r.c.evictor.Room(ctx, r.m.name, d.String(), n)
	if err != nil {
		r.c.logger.Error("the room in the cache cannot be checked", "mirror", r.m.name, "error", logErr(err))
	}
	if full != nil {
		r.c.storageFull(ctx, alerts.Subject{Setting: full.Setting, Mirror: full.Mirror,
			Limit: strconv.FormatInt(full.Limit, 10), Value: strconv.FormatInt(full.Value, 10)})
	}
	return ok
}

// diskFull raises storage-full for a write that failed for lack of space on the volume of storage.dir.
func (r *request) diskFull(ctx context.Context, err error) {
	if blob.DiskFull(err) {
		r.c.storageFull(ctx, alerts.Subject{Setting: "storage.dir"})
	}
}
