// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package npm

import (
	"context"
	"errors"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// Metadata fetches the full package document and reads its versions. For a package document request it returns
// every usable version; for a tarball request only the version asked for. Raw is the upstream document in both
// cases.
func (a *Adapter) Metadata(ctx context.Context, f ecosystem.Fetcher,
	req ecosystem.Request) (ecosystem.Metadata, error) {
	t, err := reparse(req)
	if err != nil {
		return ecosystem.Metadata{}, err
	}
	raw, err := fetch(ctx, f, t.name, maxDocBytes)
	if err != nil {
		return ecosystem.Metadata{}, err
	}
	d, err := parseDoc(raw, t.name)
	if err != nil {
		return ecosystem.Metadata{}, invalidErr(err, t.name)
	}
	if t.version == "" {
		switch {
		case len(d.versions) > 0:
			return ecosystem.Metadata{Raw: raw, Versions: d.versions}, nil
		case d.listed == 0:
			// A package whose versions were all unpublished keeps a document without versions.
			return ecosystem.Metadata{}, notFound("the upstream has no version of package %s", t.name)
		}
		return ecosystem.Metadata{}, invalidErr(errors.New("no listed version is usable"), t.name)
	}
	for _, v := range d.versions {
		if v.Version == t.version {
			return ecosystem.Metadata{Raw: raw, Versions: []ecosystem.Version{v}}, nil
		}
	}
	if d.rejected[t.version] {
		return ecosystem.Metadata{}, invalidErr(errors.New("the version object is not usable"), t.name)
	}
	return ecosystem.Metadata{}, notFound("the upstream has no version %s of package %s", t.version, t.name)
}

// fetch reads the full package document of name, up to limit bytes. The Accept header asks for the full form: a
// registry answers application/vnd.npm.install-v1+json with the abbreviated form, which has no publish time per
// version (https://github.com/npm/registry/blob/main/docs/responses/package-metadata.md).
func fetch(ctx context.Context, f ecosystem.Fetcher, name string, limit int64) ([]byte, error) {
	rc, err := f.Get(ctx, source(name), mediaFull)
	if errors.Is(err, ecosystem.ErrNotFound) {
		e := ecosystem.Errorf(ecosystem.CodeNotFound, "the upstream has no package %s", name)
		e.Err = err
		return nil, e
	}
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return ecosystem.ReadAll(rc, limit, "the upstream document of package "+name)
}

// invalidErr reports a document that mirror cannot read. A size-limit error keeps its code. The text of the
// document stays out of the message.
func invalidErr(cause error, name string) error {
	var ee *ecosystem.Error
	if errors.As(cause, &ee) {
		return ee
	}
	e := ecosystem.Errorf(ecosystem.CodeUpstreamUnavailable, "the upstream sent an invalid document for package %s",
		name)
	e.Err = cause
	return e
}
