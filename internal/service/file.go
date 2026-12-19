// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"io/fs"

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
		r.c.logger.Error("the facts of a decision cannot be read", "mirror", r.m.name, "error", err)
		return refuse(r.req, codePolicyUnavailable, msgFacts)
	}
	vf := &facts[0]
	ff := &vf.files[idx]
	d := decision{r.decide(vf, ff), vf.subject(ff)}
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
// it was opened.
func (r *request) serveFile(ctx context.Context, vf *versionFacts, ff *fileFacts, d decision) ecosystem.Answer {
	if ff.record != nil {
		f, err := r.openRecorded(ctx, ff.record)
		if err == nil {
			return r.send(ctx, f, d)
		}
		if !r.refetch(err, d.subject) {
			return refuse(r.req, codeBlobDamaged, msgBlobDamaged)
		}
	}
	key := r.m.name + "\x00" + r.hashKey(vf.v, ff.f.Path).String()
	out := r.c.flights.do(ctx, key, r.c.lim.FileTimeout, func(fctx context.Context) outcome {
		return r.download(fctx, vf, ff)
	})
	if out.fail != nil {
		return r.failed(ctx, d.subject, out.fail)
	}
	f, err := r.c.blobs.Open(ctx, out.digest)
	if err != nil {
		r.c.logger.Error("a blob cannot be opened after its download", "mirror", r.m.name, "error", err)
		return refuse(r.req, codeBlobDamaged, msgBlobDamaged)
	}
	return r.send(ctx, f, d)
}

func (r *request) openRecorded(ctx context.Context, rec *store.HashRecord) (*blob.File, error) {
	d, err := blob.DigestFromBytes(rec.SHA256[:])
	if err != nil {
		return nil, err
	}
	return r.c.blobs.Open(ctx, d)
}

// refetch reports whether a blob that failed to open is fetched again: a missing one, and a damaged one, which the
// blob store moved to quarantine (docs/concepts/09-storage-and-cache.md, "On a mismatch").
//
// TODO(#30): record the blob as absent in the database. TODO(#109): the alert blob-damaged.
func (r *request) refetch(err error, s subject) bool {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		r.c.logger.Warn("a stored file is missing; mirror fetches it again", "mirror", r.m.name, "package", s.pkg,
			"version", s.version)
		return true
	case errors.Is(err, blob.ErrMismatch):
		r.c.logger.Warn("alert: a stored file is damaged; mirror fetches it again", "alert", codeBlobDamaged,
			"mirror", r.m.name, "package", s.pkg, "version", s.version, "error", err)
		return true
	}
	r.c.logger.Error("a stored file cannot be opened", "mirror", r.m.name, "error", err)
	return false
}

// send writes the audit log entry of the serve, then hands the verified blob to the repository port. No byte leaves before the
// entry is written.
func (r *request) send(ctx context.Context, f *blob.File, d decision) ecosystem.Answer {
	e := r.event(audit.PackageServe, d.subject, string(d.Code), []audit.Note{
		{Name: "sha256", Value: f.Digest().String()},
	})
	e.WouldBlock = string(d.WouldBlock)
	if err := r.writeAudit(ctx, e); err != nil {
		_ = f.Close()
		r.c.logger.Error("the audit log entry of a serve cannot be written", "mirror", r.m.name, "error", err)
		return refuse(r.req, codeAuditUnavailable, msgAuditUnavailable)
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
	d, err := blob.DigestFromBytes(rec.SHA256[:])
	if err == nil {
		_, err = r.c.blobs.Quarantine(ctx, d)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		r.c.logger.Error("a reported file cannot be moved to quarantine", "mirror", r.m.name, "error", err)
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
