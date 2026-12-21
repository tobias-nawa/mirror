// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"fmt"
	"io/fs"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/archive"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/store"
)

const msgBlobDamaged = "the stored copy of this file is damaged and cannot be fetched again now; retry later, or " +
	"tell the operator"

// file answers a file request. The policy decides again, because a client with a lockfile asks for the file
// without asking for the list. Only a file that the metadata names is fetched.
func (r *request) file(ctx context.Context) ecosystem.Answer {
	md, ans, ok := r.fetchMetadata(ctx)
	if !ok {
		return ans
	}
	v, idx, ok := findFile(md, r.req.Path)
	if !ok {
		return refuse(r.req, ecosystem.CodeNotFound, "the upstream metadata names no file at this path")
	}
	facts, err := r.gather(ctx, []ecosystem.Version{v})
	if err != nil {
		return r.factsFailed(err)
	}
	vf := &facts[0]
	ff := &vf.files[idx]
	d := decision{r.decide(vf, ff), vf.subject(ff)}
	r.recordSight(ctx, vf.v)
	if d.Quarantine {
		r.quarantine(ctx, ff.record)
	}
	if d.Action == policy.ActionServe && !r.fileHostAllowed(ff.f.Source) {
		d.Decision = hostRefused()
	}
	if d.Action != policy.ActionServe {
		return r.blocked(ctx, d.subject, d.Decision)
	}
	return r.serveFile(ctx, vf, ff, d)
}

// findFile returns the version that holds the file with path, and its index.
func findFile(md ecosystem.Metadata, path string) (ecosystem.Version, int, bool) {
	for _, v := range md.Versions {
		for i, f := range v.Files {
			if f.Path == path {
				return v, i, true
			}
		}
	}
	return ecosystem.Version{}, 0, false
}

// serveFile serves a file the policy lets through: from the blob its hash record names, or, when that blob is
// missing or damaged, through the write path first. The bytes go out only from a blob whose hash was checked when
// it was opened, and that matches every hash the metadata of this request states.
func (r *request) serveFile(ctx context.Context, vf *versionFacts, ff *fileFacts, d decision) ecosystem.Answer {
	if ff.record != nil {
		f, err := r.openRecorded(ctx, ff.record)
		if err == nil {
			return r.checkAndSend(ctx, vf, ff, *ff.record, f, d)
		}
		if ans, ok := r.quarantined(err, ff.record, d); !ok {
			return ans
		}
		if !r.refetch(ctx, err, d.subject, recordDigest(*ff.record)) {
			return refuse(r.req, codeBlobDamaged, msgBlobDamaged)
		}
	}
	key := r.hashKey(vf.v, ff.f.Path)
	out := r.c.flights.do(ctx, r.m.name+"\x00"+key.String(), func(fctx context.Context) outcome {
		return r.download(fctx, vf, ff)
	})
	if out.fail != nil {
		return r.failed(ctx, d.subject, out.fail)
	}
	f, err := out.file, error(nil)
	if f == nil {
		f, err = r.c.blobs.Open(ctx, out.digest)
	}
	if err != nil {
		r.c.logger.Error("a blob cannot be opened after its download", "mirror", r.m.name, "error", logErr(err))
		return refuse(r.req, codeBlobDamaged, msgBlobDamaged)
	}
	// The download may have run for another request, with the hashes of its own metadata: compare with the hash
	// record it left and with the hashes this request was given.
	rec, err := r.record(ctx, key)
	if err != nil || rec == nil {
		_ = f.Close()
		r.c.logger.Error("the hash record of a download cannot be read", "mirror", r.m.name, "error", logErr(err))
		return refuse(r.req, codePolicyUnavailable, msgFacts)
	}
	return r.checkAndSend(ctx, vf, ff, *rec, f, d)
}

// quarantined answers a blob that is missing because it is in quarantine: quarantined, unless the version is
// released, which fetches it again (docs/concepts/09-storage-and-cache.md, "Quarantine and a released version"). It
// returns false when it answered.
//
// TODO(#32): read the quarantine mark from the database, so a file another node moved is refused too.
func (r *request) quarantined(err error, rec *store.HashRecord, d decision) (ecosystem.Answer, bool) {
	if !errors.Is(err, fs.ErrNotExist) {
		return ecosystem.Answer{}, true
	}
	in, qerr := r.c.blobs.InQuarantine(recordDigest(*rec))
	switch {
	case qerr != nil:
		r.c.logger.Error("quarantine cannot be read", "mirror", r.m.name, "error", logErr(qerr))
		return refuse(r.req, codeBlobDamaged, msgBlobDamaged), false
	case in && d.Code != policy.CodeMalwareRelease:
		return refuse(r.req, codeQuarantined, "the stored copy of this file is in quarantine, so mirror does not "+
			"serve it or fetch it again. Tell the operator."), false
	}
	return ecosystem.Answer{}, true
}

// checkAndSend sends f when it matches every hash the metadata of this request states, and blocks it with
// hash-mismatch otherwise.
func (r *request) checkAndSend(ctx context.Context, vf *versionFacts, ff *fileFacts, rec store.HashRecord,
	f *blob.File, d decision) ecosystem.Answer {
	fl, err := r.checkServed(ctx, vf, ff, rec, f)
	if err != nil {
		_ = f.Close()
		var le *archive.LimitError
		if errors.As(err, &le) {
			return r.failed(ctx, d.subject, archiveFailure(err).fail)
		}
		r.c.logger.Error("a stored file cannot be read for its hashes", "mirror", r.m.name, "error", logErr(err))
		return refuse(r.req, codeBlobDamaged, msgBlobDamaged)
	}
	if fl != nil {
		_ = f.Close()
		return r.failed(ctx, d.subject, fl)
	}
	return r.send(ctx, f, d)
}

func (r *request) openRecorded(ctx context.Context, rec *store.HashRecord) (*blob.File, error) {
	return r.c.blobs.Open(ctx, recordDigest(*rec))
}

// recordDigest is the digest of the blob of rec. The record holds the 32 bytes that DigestFromBytes takes, so it
// returns no error.
func recordDigest(rec store.HashRecord) blob.Digest {
	d, _ := blob.DigestFromBytes(rec.SHA256[:])
	return d
}

// refetch reports whether the blob d that failed to open is fetched again: a missing one, and a damaged one, which
// the blob store moved to quarantine and which is recorded there with the cause blob-damaged
// (docs/concepts/09-storage-and-cache.md, "On a mismatch"). Either is recorded as absent until it is stored again.
func (r *request) refetch(ctx context.Context, err error, s subject, d blob.Digest) bool {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		r.c.logger.Warn("a stored file is missing; mirror fetches it again", "mirror", r.m.name,
			"package", logText(s.pkg), "version", logText(s.version))
		r.absent(ctx, d)
		return true
	case errors.Is(err, blob.ErrMismatch):
		r.damaged(ctx, err, s)
		r.absent(ctx, d)
		return true
	}
	r.c.logger.Error("a stored file cannot be opened", "mirror", r.m.name, "error", logErr(err))
	return false
}

// damaged records a blob that the blob store moved to quarantine with the cause blob-damaged, and raises the alert
// blob-damaged. The alert is written apart from the request: a failed write of it must not stop the fetch that
// repairs the file, and the alert state holds it in memory until the database answers.
func (r *request) damaged(ctx context.Context, err error, s subject) {
	var me *blob.MismatchError
	if errors.As(err, &me) {
		_ = r.c.RecordScrubFinding(ctx, blob.Finding{Area: me.Area, Digest: me.Want, Found: me.Found,
			Quarantined: me.Quarantined})
	}
	if r.c.alerts != nil {
		_ = r.c.alerts.Raise(context.WithoutCancel(ctx), alerts.Event{Kind: codeBlobDamaged,
			Subject: r.alertSubject(s.pkg, s.version, s.file)})
		return
	}
	r.c.logger.Warn("alert: a stored file is damaged; mirror fetches it again", "alert", codeBlobDamaged,
		"mirror", r.m.name, "package", logText(s.pkg), "version", logText(s.version), "error", logErr(err))
}

// send writes the audit log entry of the serve, then hands the verified blob to the repository port. No byte
// leaves before the entry is written.
func (r *request) send(ctx context.Context, f *blob.File, d decision) ecosystem.Answer {
	e := r.event(audit.PackageServe, d.subject, string(d.Code), []audit.Note{
		{Name: "sha256", Value: f.Digest().String()},
	})
	e.WouldBlock = string(d.WouldBlock)
	if err := r.writeAudit(ctx, e); err != nil {
		_ = f.Close()
		r.c.logger.Error("the audit log entry of a serve cannot be written", "mirror", r.m.name, "error", logErr(err))
		return refuse(r.req, codeAuditUnavailable, msgAuditUnavailable)
	}
	// A file served without being stored is no blob of the cache, so it has no use to record.
	//
	// TODO(#240): the size on disk, File.DiskSize, once the blobs of private upstreams are encrypted.
	if !f.Passing() {
		r.c.uses.Served(r.m.name, f.Digest().String(), f.Size())
	}
	return ecosystem.Answer{Outcome: ecosystem.OutcomeServe, Body: f, Length: f.Size()}
}

// quarantine moves the cached copy of a version the feed reports to quarantine (rule 8 of
// docs/concepts/09-storage-and-cache.md).
//
// TODO(#32): the quarantine mark in the database, so every node and every later request knows it.
func (r *request) quarantine(ctx context.Context, rec *store.HashRecord) {
	if rec == nil {
		return
	}
	d := recordDigest(*rec)
	_, err := r.c.blobs.Quarantine(ctx, d)
	switch {
	case err == nil:
		r.absent(ctx, d)
	case !errors.Is(err, fs.ErrNotExist):
		r.c.logger.Error("a reported file cannot be moved to quarantine", "mirror", r.m.name, "error", logErr(err))
	}
}

// absent records the blob d as absent, so the use of the cache no longer counts it. A failed write is logged: the
// scrub finds the file missing again.
func (r *request) absent(ctx context.Context, d blob.Digest) {
	if err := r.c.st.MarkBlobAbsent(ctx, d.String()); err != nil {
		r.c.logger.Error("a missing blob cannot be recorded", "mirror", r.m.name, "error", logErr(err))
	}
}

// failed answers a download that did not end in a stored blob. A file whose bytes differ from its hash record is a
// block with an alert; every other failure is an error that is not a decision.
func (r *request) failed(ctx context.Context, s subject, f *failure) ecosystem.Answer {
	if !f.block {
		return refuse(r.req, f.code, f.msg)
	}
	d := policy.Decision{Action: policy.ActionBlock, Code: policy.Code(f.code), Check: 4,
		Alert: f.code == codeHashMismatch}
	return r.blocked(ctx, s, d, f.notes...)
}

// RecordScrubFinding records a blob that the blob store moved to quarantine because its bytes no longer match its
// name, found by a read or by the scrub, so that listQuarantinedFiles shows it with the cause blob-damaged, the
// expected sha256, and the sha256 of the bytes found. Any other finding records nothing. A failed record is logged
// with a fixed text and returned: the scrub stops its pass on it. It is the Visit of blob.ScrubOptions for the part
// that the database holds.
//
// TODO(#261): run the scrub as a background job per cache.scrub_interval and cache.scrub_rate, with this as its Visit.
func (c *Core) RecordScrubFinding(ctx context.Context, f blob.Finding) error {
	if !f.Quarantined || f.Area != blob.AreaBlobs || f.Found.IsZero() {
		return nil
	}
	err := c.st.PutQuarantineFile(ctx, store.QuarantineFile{SHA256: f.Found.String(), Cause: store.CauseBlobDamaged,
		Expected: f.Digest.String(), MovedAt: c.now().UTC()})
	if err != nil {
		c.logger.Error("a damaged file in quarantine cannot be recorded", "cause", "database write")
		return fmt.Errorf("record a damaged blob: %w", err)
	}
	return nil
}
