// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package cargo

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// Metadata fetches the documents that answer req: the index file of the crate and the upstream config.json, whose
// "dl" template gives the download URL of each version. An index request gets every usable version, a download
// request only the version asked for. Raw is the upstream index file in both cases.
//
// config.json asks no upstream: mirror writes its own, which points the downloads to mirror.
func (a *Adapter) Metadata(ctx context.Context, f ecosystem.Fetcher,
	req ecosystem.Request) (ecosystem.Metadata, error) {
	t, err := a.reparse(req)
	if err != nil {
		return ecosystem.Metadata{}, err
	}
	if t.ep == epConfig {
		return ecosystem.Metadata{}, nil
	}
	crate := strings.ToLower(t.name)
	raw, err := fetch(ctx, f, indexPath(crate), maxIndexBytes, "the upstream index file of crate "+crate)
	if err != nil {
		return ecosystem.Metadata{}, notFoundAs(err, "the upstream has no crate %s", crate)
	}
	lines, listed, err := a.parseIndex(raw, crate)
	if err != nil {
		return ecosystem.Metadata{}, invalidErr(err, "the upstream sent an unusable index file for crate "+crate)
	}
	if listed == 0 {
		return ecosystem.Metadata{}, notFound("the upstream lists no version of crate %s", crate)
	}
	cfg, err := fetch(ctx, f, configPath, maxConfigBytes, "the upstream config.json")
	if errors.Is(err, ecosystem.ErrNotFound) {
		// An index without config.json is broken, and the crate exists: the client must not read "not here".
		e := ecosystem.Errorf(ecosystem.CodeUpstreamUnavailable, "the upstream has no config.json")
		e.Err = err
		return ecosystem.Metadata{}, e
	}
	if err != nil {
		return ecosystem.Metadata{}, err
	}
	dl, err := parseConfig(cfg)
	if err != nil {
		return ecosystem.Metadata{}, invalidErr(err, "the upstream sent an unusable config.json")
	}
	if t.ep == epIndex {
		versions := a.versions(lines, dl, req.Package)
		if len(versions) == 0 {
			return ecosystem.Metadata{}, invalidErr(errors.New("no line is usable"),
				"the upstream sent an unusable index file for crate "+crate)
		}
		return ecosystem.Metadata{Raw: raw, Versions: versions}, nil
	}
	for _, l := range lines {
		if l.name != t.name || l.vers != t.version {
			continue
		}
		v, err := a.version(l, dl, req.Package)
		if err != nil {
			return ecosystem.Metadata{}, invalidErr(err, fmt.Sprintf("the upstream states no usable download "+
				"URL for crate %s version %s", t.name, t.version))
		}
		return ecosystem.Metadata{Raw: raw, Versions: []ecosystem.Version{v}}, nil
	}
	return ecosystem.Metadata{}, notFound("the upstream lists no version %s of crate %s", t.version, t.name)
}

// versions turns the usable lines into versions with one file each. A line whose download URL cannot be built
// is left out: mirror could never fetch its file.
func (a *Adapter) versions(lines []line, dl, pkg string) []ecosystem.Version {
	out := make([]ecosystem.Version, 0, len(lines))
	for _, l := range lines {
		if v, err := a.version(l, dl, pkg); err == nil {
			out = append(out, v)
		}
	}
	return out
}

var errOtherPackage = errors.New("the name rule of the policy gives the line another package name")

// version turns one line into a version of the package pkg with one file. A line whose name the policy rule
// maps to another package is refused, as a line of another crate is.
func (a *Adapter) version(l line, dl, pkg string) (ecosystem.Version, error) {
	if n, err := a.normalize(l.name); err != nil || n != pkg {
		return ecosystem.Version{}, errOtherPackage
	}
	src, err := downloadURL(dl, l)
	if err != nil {
		return ecosystem.Version{}, err
	}
	file := ecosystem.File{Path: downloadPath(l.name, l.vers), Source: src}
	if l.cksum != "" {
		file.Hashes = []ecosystem.Hash{{Algorithm: HashSHA256, Value: l.cksum}}
	}
	return ecosystem.Version{
		Package:         pkg,
		Version:         l.vers,
		Published:       l.published,
		Files:           []ecosystem.File{file},
		ExternalSources: l.external,
	}, nil
}

// fetch reads one upstream document up to limit bytes.
func fetch(ctx context.Context, f ecosystem.Fetcher, source string, limit int64, what string) ([]byte, error) {
	rc, err := f.Get(ctx, source, "")
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return ecosystem.ReadAll(rc, limit, what)
}

// notFoundAs gives a not-found error of the fetcher the code not-found and the message. Every other error stays
// as it is.
func notFoundAs(err error, format string, args ...any) error {
	if !errors.Is(err, ecosystem.ErrNotFound) {
		return err
	}
	e := ecosystem.Errorf(ecosystem.CodeNotFound, format, args...)
	e.Err = err
	return e
}

// invalidErr reports an upstream document that mirror cannot use. A size-limit error keeps its code. The text of
// the document stays out of the message.
func invalidErr(cause error, msg string) error {
	var ee *ecosystem.Error
	if errors.As(cause, &ee) {
		return ee
	}
	e := ecosystem.Errorf(ecosystem.CodeUpstreamUnavailable, "%s", msg)
	e.Err = cause
	return e
}
