// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package gomod

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// Limits on the upstream documents this adapter reads. The protocol sets none.
const (
	// maxListBytes: proxy.golang.org sent 16281 bytes for the 1865 versions of github.com/aws/aws-sdk-go on
	// 2026-12-18. 4 MiB is 250 times that. Starting value.
	maxListBytes = 4 << 20
	// maxListVersions bounds the .info requests one list causes: five times the 1865 versions above. Starting
	// value.
	maxListVersions = 10000
	// maxInfoBytes: a .info from proxy.golang.org is about 200 bytes with its Origin field. Starting value.
	maxInfoBytes = 64 << 10
	// infoWorkers is how many .info documents one list fetches at a time. Starting value.
	infoWorkers = 8
)

// Accept headers. The protocol defines none; these name what the go command reads.
const (
	acceptText = "text/plain"
	acceptJSON = "application/json"
)

// Metadata fetches the documents that answer req.
//
// A list or @latest request costs one request for @v/list and one .info request per listed version, because
// only .info states the time of a version (https://go.dev/ref/mod#goproxy-protocol). The core's metadata cache
// keeps the .info documents, so a second list fetches only the new versions.
func (a *Adapter) Metadata(ctx context.Context, f ecosystem.Fetcher,
	req ecosystem.Request) (ecosystem.Metadata, error) {
	t, err := reparse(req)
	if err != nil {
		return ecosystem.Metadata{}, err
	}
	switch t.ep {
	case epList, epLatest:
		return a.listMetadata(ctx, f, t)
	}
	return a.versionMetadata(ctx, f, t, req.Private)
}

// listMetadata reads @v/list and the .info of every listed version. For @latest with an empty list it reads the
// upstream @latest, which names a pseudo-version when the module has no tagged version.
func (a *Adapter) listMetadata(ctx context.Context, f ecosystem.Fetcher, t target) (ecosystem.Metadata, error) {
	raw, err := fetch(ctx, f, t.with(epList, ""), maxListBytes)
	if err != nil && !(t.ep == epLatest && errors.Is(err, ecosystem.ErrNotFound)) {
		return ecosystem.Metadata{}, upstreamErr(err, "module %s", t.module)
	}
	list, err := parseList(raw, t.major)
	if err != nil {
		return ecosystem.Metadata{}, err
	}
	if len(list) == 0 && t.ep == epLatest {
		return latestMetadata(ctx, f, t)
	}
	versions, err := fetchInfos(ctx, f, t, list)
	if err != nil {
		return ecosystem.Metadata{}, err
	}
	return ecosystem.Metadata{Raw: raw, Versions: versions}, nil
}

// latestMetadata reads the upstream @latest. Its version is checked like any other.
func latestMetadata(ctx context.Context, f ecosystem.Fetcher, t target) (ecosystem.Metadata, error) {
	raw, err := fetch(ctx, f, t, maxInfoBytes)
	if err != nil {
		return ecosystem.Metadata{}, upstreamErr(err, "module %s", t.module)
	}
	info, err := parseInfo(raw, "")
	if err != nil && !errors.Is(err, errPseudoTime) {
		return ecosystem.Metadata{}, invalidErr(err, "@latest of module %s", t.module)
	}
	v, ok := parseVersion(info.Version)
	if !ok || !checkMajor(v, info.Version, t.major) {
		return ecosystem.Metadata{}, invalidErr(nil, "@latest of module %s", t.module)
	}
	return ecosystem.Metadata{Raw: raw, Versions: []ecosystem.Version{
		{Package: t.module, Version: info.Version, Published: info.Time},
	}}, nil
}

// versionMetadata reads the .info of one version. For a .mod or .zip request it adds both files of the version
// with their hashes. For a .info request the version has no files, as in a list: the checksum database is asked
// only when a file is asked for, and never for a private module.
func (a *Adapter) versionMetadata(ctx context.Context, f ecosystem.Fetcher, t target,
	private bool) (ecosystem.Metadata, error) {
	raw, err := fetch(ctx, f, t.with(epInfo, t.version), maxInfoBytes)
	if err != nil {
		return ecosystem.Metadata{}, upstreamErr(err, "version %s of module %s", t.version, t.module)
	}
	info, err := parseInfo(raw, t.version)
	if err != nil && !errors.Is(err, errPseudoTime) {
		return ecosystem.Metadata{}, invalidErr(err, ".info of module %s version %s", t.module, t.version)
	}
	var files []ecosystem.File
	if t.ep == epMod || t.ep == epZip {
		if files, err = a.files(ctx, t, private); err != nil {
			return ecosystem.Metadata{}, err
		}
	}
	return ecosystem.Metadata{Raw: raw, Versions: []ecosystem.Version{
		{Package: t.module, Version: t.version, Published: info.Time, Files: files},
	}}, nil
}

// fetch reads one upstream document of t up to limit bytes.
func fetch(ctx context.Context, f ecosystem.Fetcher, t target, limit int64) ([]byte, error) {
	accept := acceptJSON
	if t.ep == epList {
		accept = acceptText
	}
	rc, err := f.Get(ctx, t.source(), accept)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return ecosystem.ReadAll(rc, limit, "the upstream answer for "+t.source())
}

// parseList returns the canonical versions of an @v/list document that fit the major version of the module, once
// each, in the upstream order. A line holds a version and may hold more fields, which the go command ignores
// (cmd/go/internal/modfetch/proxy.go, Versions). A line that is not a canonical version of this module is
// skipped, as the go command skips it; it is never listed.
func parseList(data []byte, major string) ([]string, error) {
	var out []string
	seen := make(map[string]bool)
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || seen[fields[0]] {
			continue
		}
		v, ok := parseVersion(fields[0])
		if !ok || !checkMajor(v, fields[0], major) {
			continue
		}
		if len(out) == maxListVersions {
			return nil, ecosystem.Errorf(ecosystem.CodeSizeLimit, "the upstream lists more than %d versions",
				maxListVersions)
		}
		seen[fields[0]] = true
		out = append(out, fields[0])
	}
	return out, nil
}

// info is the part of a .info document that mirror reads.
type info struct {
	Version string
	Time    time.Time // zero when the document has no Time
}

// errPseudoTime marks a .info whose Time differs from the time in its pseudo-version. parseInfo then returns the
// version with a zero time, so the policy blocks it with publish-time-missing.
var errPseudoTime = errors.New("Time differs from the timestamp of the pseudo-version")

// parseInfo parses a .info document: a JSON object whose Version is the canonical version and whose optional
// Time is in RFC 3339 format (https://go.dev/ref/mod#goproxy-protocol). When want is not empty, Version must be
// exactly want, as the go command requires (cmd/go/internal/modfetch/proxy.go, Stat). For a pseudo-version, Time
// must be the UTC time in the version string (https://go.dev/ref/mod#pseudo-versions): an upstream that sends a
// later time would shorten the cooldown.
func parseInfo(data []byte, want string) (info, error) {
	var doc struct {
		Version *string
		Time    *string
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return info{}, errors.New("not a JSON object")
	}
	if doc.Version == nil {
		return info{}, errors.New("no Version")
	}
	if want != "" && *doc.Version != want {
		return info{}, errors.New("Version names another version")
	}
	out := info{Version: *doc.Version}
	if doc.Time != nil {
		t, err := time.Parse(time.RFC3339, *doc.Time)
		if err != nil {
			return info{}, errors.New("Time is not in RFC 3339 format")
		}
		out.Time = t.UTC()
	}
	if ts, ok := pseudoTime(out.Version); ok && !out.Time.Equal(ts) {
		return info{Version: out.Version}, errPseudoTime
	}
	return out, nil
}

// pseudoTime returns the time in a pseudo-version: the 14 digits yyyymmddhhmmss before the last "-", after "-" or
// "." (https://go.dev/ref/mod#pseudo-versions).
func pseudoTime(v string) (time.Time, bool) {
	if !isPseudo(v) {
		return time.Time{}, false
	}
	v = strings.TrimSuffix(v, incompatible)
	v = v[:strings.LastIndexByte(v, '-')]
	ts := v[strings.LastIndexAny(v, "-.")+1:]
	t, err := time.Parse("20060102150405", ts)
	return t, err == nil
}

// fetchInfos reads the .info of every version, infoWorkers at a time. A version whose .info is missing or
// invalid keeps a zero time, so the policy blocks it with publish-time-missing; any other error ends the list.
func fetchInfos(ctx context.Context, f ecosystem.Fetcher, t target, list []string) ([]ecosystem.Version, error) {
	out := make([]ecosystem.Version, len(list))
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		wg       sync.WaitGroup
		once     sync.Once
		firstErr error
	)
	jobs := make(chan int)
	for range min(infoWorkers, len(list)) {
		wg.Go(func() {
			for i := range jobs {
				published, err := infoTime(ctx, f, t.with(epInfo, list[i]))
				if err != nil {
					once.Do(func() { firstErr = err; cancel() })
					continue
				}
				out[i] = ecosystem.Version{Package: t.module, Version: list[i], Published: published}
			}
		})
	}
	for i := range list {
		if ctx.Err() != nil {
			break
		}
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// infoTime returns the time of one listed version, or zero when the upstream has no valid .info for it.
func infoTime(ctx context.Context, f ecosystem.Fetcher, t target) (time.Time, error) {
	raw, err := fetch(ctx, f, t, maxInfoBytes)
	var ee *ecosystem.Error
	switch {
	case errors.Is(err, ecosystem.ErrNotFound), errors.As(err, &ee) && ee.Code == ecosystem.CodeSizeLimit:
		return time.Time{}, nil
	case err != nil:
		return time.Time{}, err
	}
	in, err := parseInfo(raw, t.version)
	if err != nil {
		return time.Time{}, nil
	}
	return in.Time, nil
}

// upstreamErr maps a not-found answer of the upstream to CodeNotFound and returns every other error unchanged.
func upstreamErr(err error, format string, args ...any) error {
	if errors.Is(err, ecosystem.ErrNotFound) {
		e := ecosystem.Errorf(ecosystem.CodeNotFound, "the upstream has no "+format, args...)
		e.Err = err
		return e
	}
	return err
}

// invalidErr reports an upstream document that breaks the protocol. Its text stays out of the message.
func invalidErr(cause error, format string, args ...any) error {
	e := ecosystem.Errorf(ecosystem.CodeUpstreamUnavailable, "the upstream sent an invalid "+format, args...)
	e.Err = cause
	return e
}
