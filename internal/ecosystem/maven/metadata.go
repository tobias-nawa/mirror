// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package maven

import (
	"context"
	"errors"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// Metadata fetches the documents that answer req. For maven-metadata.xml and its checksum files that is the
// upstream maven-metadata.xml of the artifact, with every version it lists that mirror serves and the Last-Modified
// time of the POM of each; Raw is that document. For a file and its checksum files it is the version of the file,
// with that one file, its trusted hash, and its own Last-Modified time; Raw is the checksum file asked for, or nil
// for the file itself.
func (a *Adapter) Metadata(ctx context.Context, f ecosystem.Fetcher,
	req ecosystem.Request) (ecosystem.Metadata, error) {
	t, err := a.reparse(req)
	if err != nil {
		return ecosystem.Metadata{}, err
	}
	if t.ep == epMetadata || t.ep == epMetadataSum {
		return a.versionList(ctx, f, t, req.Package)
	}
	return a.fileVersion(ctx, f, t, req.Package)
}

// versionList reads the maven-metadata.xml of the artifact of t. A file with plugin prefixes and no version mirror
// serves is still an answer: it is the metadata of a group.
func (a *Adapter) versionList(ctx context.Context, f ecosystem.Fetcher, t target,
	pkg string) (ecosystem.Metadata, error) {
	raw, err := fetch(ctx, f, t.docPath(), maxMetadataBytes, "the upstream maven-metadata.xml of "+t.name())
	if err != nil {
		return ecosystem.Metadata{}, notFoundAs(err, "the upstream has no artifact %s", t.name())
	}
	doc, err := parseMetadata(raw, t.groupID(), t.artifact)
	if errors.Is(err, errTooMany) {
		return ecosystem.Metadata{}, ecosystem.Errorf(ecosystem.CodeSizeLimit,
			"the upstream maven-metadata.xml of %s lists more than %d entries", t.name(), maxVersions)
	}
	if err != nil {
		return ecosystem.Metadata{}, invalidErr(err, "the upstream sent an unusable maven-metadata.xml for "+t.name())
	}
	listed := a.served(doc.versions)
	if len(listed) == 0 && len(servedPlugins(doc.plugins)) == 0 {
		return ecosystem.Metadata{}, notFound("the upstream lists no release version of %s", t.name())
	}
	times, err := a.publishTimes(ctx, f, t, listed)
	if err != nil {
		return ecosystem.Metadata{}, err
	}
	versions := make([]ecosystem.Version, len(listed))
	for i, v := range listed {
		versions[i] = ecosystem.Version{Package: pkg, Version: v, Published: times[v]}
	}
	return ecosystem.Metadata{Raw: raw, Versions: versions}, nil
}

// served returns the versions of a list that mirror can serve, in the order of the list and each once: valid
// characters, a key under the version rule, and no SNAPSHOT. Every other entry is left out, so it is never listed.
func (a *Adapter) served(list []string) []string {
	var out []string
	seen := make(map[string]bool, len(list))
	for _, v := range list {
		if seen[v] || !versionChars(v) || isSnapshot(v) {
			continue
		}
		if k, err := a.versionKey(v); err != nil || k == "" {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

// fileVersion reads the facts of the file of t: its Last-Modified time, its trusted hash, and the Last-Modified time
// of the POM of its version. The adapter does not check that maven-metadata.xml lists the version: Maven fetches a
// fixed version without reading the list, and the policy decides the version by its own time either way. A file
// without a time of its own gets none for its version either, so the policy does not decide it by the POM alone.
func (a *Adapter) fileVersion(ctx context.Context, f ecosystem.Fetcher, t target,
	pkg string) (ecosystem.Metadata, error) {
	file := t.docPath()
	what := t.name() + " " + t.version + " file " + t.file
	filePub, err := modTime(ctx, f, file)
	if err != nil {
		return ecosystem.Metadata{}, notFoundAs(err, "the upstream has no %s", what)
	}
	pomPub, err := modTime(ctx, f, t.pomPath(t.version))
	if err != nil && !errors.Is(err, ecosystem.ErrNotFound) {
		return ecosystem.Metadata{}, err
	}
	if filePub.IsZero() {
		pomPub = filePub
	}
	s := &sums{f: f, file: file, got: map[string][]byte{}}
	hashes, err := s.trustedHash(ctx)
	if err != nil {
		return ecosystem.Metadata{}, err
	}
	var raw []byte
	if t.sum != "" {
		raw, err = s.get(ctx, t.sum)
		if err != nil {
			return ecosystem.Metadata{}, notFoundAs(err, "the upstream has no %s checksum of %s", t.sum, what)
		}
		if _, err := parseSum(raw, t.sum); err != nil {
			return ecosystem.Metadata{}, invalidErr(err, "the upstream sent an unusable "+t.sum+" checksum of "+what)
		}
	}
	v := ecosystem.Version{
		Package:   pkg,
		Version:   t.version,
		Published: pomPub,
		Files:     []ecosystem.File{{Path: file, Source: file, Hashes: hashes, Published: filePub}},
	}
	return ecosystem.Metadata{Raw: raw, Versions: []ecosystem.Version{v}}, nil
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

// invalidErr reports an upstream document that mirror cannot use. An error with a code, such as size-limit, keeps
// it. The text of the document stays out of the message.
func invalidErr(cause error, msg string) error {
	var ee *ecosystem.Error
	if errors.As(cause, &ee) {
		return ee
	}
	e := ecosystem.Errorf(ecosystem.CodeUpstreamUnavailable, "%s", msg)
	e.Err = cause
	return e
}
