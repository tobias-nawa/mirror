// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"io"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/store"
)

// checkServed compares the blob a request is about to serve with every hash the metadata of this request states
// (check 4 on the bytes). The bytes may come from the cache, or from a download another request started with its
// own metadata. The sha256 and the type hash compare with rec, the hash record of the blob; any other stated
// algorithm is computed from the blob, because an algorithm nobody checked is never a match. It returns a
// hash-mismatch failure, or nil when every stated hash matches.
func (r *request) checkServed(ctx context.Context, vf *versionFacts, ff *fileFacts, rec store.HashRecord,
	f *blob.File) (*failure, error) {
	got := rec
	copy(got.SHA256[:], f.Digest().Bytes())
	if rec.SHA256 != got.SHA256 || differsFromRecord(ff.f, rec) {
		return mismatch(rec, got).fail, nil
	}
	var algs []string
	for _, h := range knownHashes(ff.f.Hashes) {
		if h.Algorithm != algSHA256 && (rec.TypeHashAlg == "" || recordAlg(h.Algorithm) != rec.TypeHashAlg) {
			algs = append(algs, h.Algorithm)
		}
	}
	if len(algs) == 0 {
		return nil, nil
	}
	values, err := r.computeHashes(ctx, vf, algs, f)
	if err != nil {
		return nil, err
	}
	for _, h := range knownHashes(ff.f.Hashes) {
		if v, ok := values[h.Algorithm]; ok && !sameValue(h.Algorithm, h.Value, v) {
			return &failure{code: codeHashMismatch, block: true, notes: []audit.Note{
				{Name: "algorithm", Value: h.Algorithm},
				{Name: "sha256", Value: f.Digest().String()},
			}}, nil
		}
	}
	return nil, nil
}

// computeHashes reads the blob once for the hashes in algs.
func (r *request) computeHashes(ctx context.Context, vf *versionFacts, algs []string,
	f *blob.File) (map[string]string, error) {
	hs, err := newHashers(algs)
	if err != nil {
		return nil, err
	}
	if _, err := io.Copy(hs, io.NewSectionReader(f, 0, f.Size())); err != nil {
		return nil, err
	}
	return hs.values(ctx, f, f.Size(), f.Digest(), goFile{module: vf.v.Package, version: vf.v.Version},
		r.c.lim.Archive)
}
