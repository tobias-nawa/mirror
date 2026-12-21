// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"io/fs"
	"slices"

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
	// Only metadata that states a hash for the file shows that the upstream lists the version. Without one, the
	// name and version may be the adapter's reading of the client's path, and a sight would let any client create
	// rows. A Go module whose hash its first download decides is listed by an upstream the operator trusts.
	if len(ff.f.Hashes) > 0 || r.firstDownload(vf.v.Package) {
		r.recordSight(ctx, vf.v)
	}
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
		if !r.refetch(ctx, err, d.subject) {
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
	f, err := r.c.blobs.Open(ctx, out.digest)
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

// refetch reports whether a blob that failed to open is fetched again: a missing one, and a damaged one, which the
// blob store moved to quarantine (docs/concepts/09-storage-and-cache.md, "On a mismatch").
//
// TODO(#30): record the blob as absent in the database.
func (r *request) refetch(ctx context.Context, err error, s subject) bool {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		r.c.logger.Warn("a stored file is missing; mirror fetches it again", "mirror", r.m.name,
			"package", logText(s.pkg), "version", logText(s.version))
		return true
	case errors.Is(err, blob.ErrMismatch) && r.c.alerts != nil:
		// The alert is written apart from the request: a failed write of it must not stop the fetch that repairs
		// the file, and the alert state holds it in memory until the database answers.
		_ = r.c.alerts.Raise(context.WithoutCancel(ctx), alerts.Event{Kind: codeBlobDamaged,
			Subject: r.alertSubject(s.pkg, s.version, s.file)})
		return true
	case errors.Is(err, blob.ErrMismatch):
		r.c.logger.Warn("alert: a stored file is damaged; mirror fetches it again", "alert", codeBlobDamaged,
			"mirror", r.m.name, "package", logText(s.pkg), "version", logText(s.version), "error", logErr(err))
		return true
	}
	r.c.logger.Error("a stored file cannot be opened", "mirror", r.m.name, "error", logErr(err))
	return false
}

// send writes the audit log entry of the serve, then hands the verified blob to the repository port. No byte
// leaves before the entry is written.
func (r *request) send(ctx context.Context, f *blob.File, d decision) ecosystem.Answer {
	ct := contentType(r.req)
	if r.req.Form == ecosystem.FormManifest {
		var ans ecosystem.Answer
		var ok bool
		if ct, ans, ok = r.manifestType(ctx, f); !ok {
			_ = f.Close()
			return ans
		}
	}
	e := r.event(audit.PackageServe, d.subject, string(d.Code), []audit.Note{
		{Name: "sha256", Value: f.Digest().String()},
	})
	e.WouldBlock = string(d.WouldBlock)
	if err := r.writeAudit(ctx, e); err != nil {
		_ = f.Close()
		r.c.logger.Error("the audit log entry of a serve cannot be written", "mirror", r.m.name, "error", logErr(err))
		return refuse(r.req, codeAuditUnavailable, msgAuditUnavailable)
	}
	return ecosystem.Answer{Outcome: ecosystem.OutcomeServe, Body: f, Length: f.Size(),
		ContentType: ct, Digest: "sha256:" + f.Digest().String()}
}

// maxManifestReads bounds the manifests the core holds in memory at once, each at most MaxManifestSize: 16 reads
// hold at most 64 MiB, whatever the number of requests, also of HEAD requests, which read the manifest too.
// Starting value.
const maxManifestReads = 16

// manifestType reads the verified manifest f and returns the media type the adapter names for it. It refuses a
// manifest larger than MaxManifestSize, and one whose media type is not in ManifestMediaTypes, so a client never
// gets a manifest with a Content-Type that is a guess.
func (r *request) manifestType(ctx context.Context, f *blob.File) (string, ecosystem.Answer, bool) {
	mt, ok := r.a.(ecosystem.ManifestTyper)
	if !ok {
		r.c.logger.Error("the adapter has no media type for a manifest", "mirror", r.m.name)
		return "", refuse(r.req, codeDownloadInvalid, msgManifestType), false
	}
	if f.Size() > ecosystem.MaxManifestSize {
		return "", refuse(r.req, ecosystem.CodeSizeLimit, "the manifest is larger than 4 MiB"), false
	}
	select {
	case r.c.manifestReads <- struct{}{}:
		defer func() { <-r.c.manifestReads }()
	case <-ctx.Done():
		return "", refuse(r.req, ecosystem.CodeUpstreamUnavailable, "mirror is busy; retry later"), false
	}
	buf := make([]byte, f.Size())
	if _, err := f.ReadAt(buf, 0); err != nil {
		r.c.logger.Error("a stored manifest cannot be read", "mirror", r.m.name, "error", logErr(err))
		return "", refuse(r.req, codeBlobDamaged, "mirror cannot read the stored file; retry later, or tell the operator"), false
	}
	t, err := mt.MediaType(buf)
	if err != nil || !slices.Contains(ecosystem.ManifestMediaTypes, t) {
		return "", refuse(r.req, codeDownloadInvalid, msgManifestType), false
	}
	return t, ecosystem.Answer{}, true
}

// quarantine moves the cached copy of a version the feed reports to quarantine (rule 8 of
// docs/concepts/09-storage-and-cache.md).
//
// TODO(#32): the quarantine mark in the database, so every node and every later request knows it.
func (r *request) quarantine(ctx context.Context, rec *store.HashRecord) {
	if rec == nil {
		return
	}
	_, err := r.c.blobs.Quarantine(ctx, recordDigest(*rec))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		r.c.logger.Error("a reported file cannot be moved to quarantine", "mirror", r.m.name, "error", logErr(err))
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
