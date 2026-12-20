// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package pypi

import (
	"context"
	"errors"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// Metadata fetches the project page that answers req, in the JSON form, and parses it. A file request gets the
// version of that file with all its files, so the core checks the hashes of the whole version.
//
// The project list asks no upstream: it names every project of the upstream, pip and uv never read it, and mirror
// has no decision for a project nobody asked for. Render answers it with an empty list.
func (a *Adapter) Metadata(ctx context.Context, f ecosystem.Fetcher,
	req ecosystem.Request) (ecosystem.Metadata, error) {
	t, err := a.reparse(req)
	if err != nil {
		return ecosystem.Metadata{}, err
	}
	if t.ep == epRoot {
		return ecosystem.Metadata{}, nil
	}
	raw, files, err := a.fetchPage(ctx, f, t.project)
	if err != nil {
		return ecosystem.Metadata{}, err
	}
	versions := groupVersions(t.project, files)
	if t.ep == epProject {
		return ecosystem.Metadata{Raw: raw, Versions: versions}, nil
	}
	// The path names the version. Compare no version: the group reports the normal form of its first file, which
	// can differ from the one in this file name.
	want := t.path()
	for _, v := range versions {
		for _, file := range v.Files {
			if file.Path == want {
				return ecosystem.Metadata{Raw: raw, Versions: []ecosystem.Version{v}}, nil
			}
		}
	}
	return ecosystem.Metadata{}, ecosystem.Errorf(ecosystem.CodeNotFound,
		"the upstream lists no file %s of project %s", t.filename+metadataName(t.ep), t.project)
}

func metadataName(ep endpoint) string {
	if ep == epCoreMetadata {
		return metadataSuffix
	}
	return ""
}

// fetchPage reads and parses the project page of project. The upstream URL is the simple root, the URL pip takes as
// --index-url, and the project page is <root>/<project>/ (PEP 503).
func (a *Adapter) fetchPage(ctx context.Context, f ecosystem.Fetcher,
	project string) ([]byte, []distFile, error) {
	source := project + "/"
	rc, err := f.Get(ctx, source, MediaJSON)
	if errors.Is(err, ecosystem.ErrNotFound) {
		e := ecosystem.Errorf(ecosystem.CodeNotFound, "the upstream has no project %s", project)
		e.Err = err
		return nil, nil, e
	}
	if err != nil {
		return nil, nil, err
	}
	defer rc.Close()
	raw, err := ecosystem.ReadAll(rc, maxPageBytes, "the upstream page of project "+project)
	if err != nil {
		return nil, nil, err
	}
	files, err := a.parsePage(raw, project)
	if errors.Is(err, errTooMany) {
		return nil, nil, ecosystem.Errorf(ecosystem.CodeSizeLimit,
			"the upstream page of project %s lists more than %d files", project, maxFiles)
	}
	if err != nil {
		e := ecosystem.Errorf(ecosystem.CodeUpstreamUnavailable,
			"the upstream sent an invalid page for project %s", project)
		e.Err = err
		return nil, nil, e
	}
	return raw, files, nil
}

// groupVersions turns the files into versions, in the order the page names them first. A file with core
// metadata that has a sha256 adds a second file, <filename>.metadata, with the publish time of its distribution.
//
// Version.Published is the latest upload-time of the files, and zero when one file has none. The core decides
// each file by its own time (docs/concepts/04-policy-model.md), and a core that decided by the version alone
// would then never serve a file before its own cooldown ends.
func groupVersions(project string, files []distFile) []ecosystem.Version {
	var out []ecosystem.Version
	index := make(map[string]int)
	missing := make(map[int]bool)
	for _, f := range files {
		i, ok := index[f.key]
		if !ok {
			i = len(out)
			index[f.key] = i
			out = append(out, ecosystem.Version{Package: project, Version: f.version})
		}
		v := &out[i]
		if f.uploaded.IsZero() {
			missing[i] = true
		} else if f.uploaded.After(v.Published) {
			v.Published = f.uploaded
		}
		p := target{ep: epFile, project: project, filename: f.filename}.path()
		file := ecosystem.File{Path: p, Source: f.source, Published: f.uploaded}
		if f.sha256 != "" {
			file.Hashes = []ecosystem.Hash{{Algorithm: HashSHA256, Value: f.sha256}}
		}
		v.Files = append(v.Files, file)
		if f.metadataSHA256 != "" {
			v.Files = append(v.Files, ecosystem.File{
				Path:      p + metadataSuffix,
				Source:    f.source + metadataSuffix,
				Hashes:    []ecosystem.Hash{{Algorithm: HashSHA256, Value: f.metadataSHA256}},
				Published: f.uploaded,
			})
		}
	}
	for i := range out {
		if missing[i] {
			out[i].Published = time.Time{}
		}
	}
	return out
}
