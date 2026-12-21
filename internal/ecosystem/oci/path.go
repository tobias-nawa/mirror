// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oci

import (
	"regexp"
	"strings"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// The grammar of the distribution specification ("Pulling manifests"): a repository name of path components, and
// a tag of at most 128 characters.
var (
	namePattern = regexp.MustCompile(`^[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*)*$`)
	tagPattern  = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}$`)
)

// maxName bounds a repository name. The specification sets no limit but notes that many clients cap the host, the
// port, and the name together at 255 characters, so a longer name reaches no client.
const maxName = 255

// digestPrefix starts the only digest this adapter accepts. mirror computes sha256 itself; a digest of another
// algorithm could not be checked, so it is refused.
const digestPrefix = "sha256:"

// The endpoints of a request path.
const (
	endManifests = "manifests"
	endBlobs     = "blobs"
	endReferrers = "referrers"
	endTags      = "tags/list"
)

// target is a parsed request path.
type target struct {
	repo, end, ref string
}

// path rebuilds the request path from the checked values.
func (t target) path() string {
	if t.end == endTags {
		return t.repo + "/" + endTags
	}
	return t.repo + "/" + t.end + "/" + t.ref
}

// isDigest reports whether s is "sha256:" and 64 lower-case hex digits.
func isDigest(s string) bool {
	hex, ok := strings.CutPrefix(s, digestPrefix)
	if !ok || len(hex) != 64 {
		return false
	}
	for i := 0; i < len(hex); i++ {
		if c := hex[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// parsePath splits a path into the repository, the endpoint, and the reference, and checks each against the
// grammar. The reference is the last segment, so a repository name may hold a segment such as "blobs".
func parsePath(path string) (target, error) {
	notFound := ecosystem.Errorf(ecosystem.CodeNotFound, "the path is no pull request of the OCI distribution "+
		"specification")
	var t target
	if repo, ok := strings.CutSuffix(path, "/"+endTags); ok {
		t = target{repo: repo, end: endTags}
	} else {
		rest, ref, ok1 := cutLast(path)
		repo, end, ok2 := cutLast(rest)
		if !ok1 || !ok2 {
			return target{}, notFound
		}
		t = target{repo: repo, end: end, ref: ref}
	}
	if len(t.repo) > maxName || !namePattern.MatchString(t.repo) {
		return target{}, ecosystem.Errorf(ecosystem.CodeNotFound, "the repository name is not valid: lower-case "+
			"letters, digits, and separators, at most %d characters", maxName)
	}
	switch t.end {
	case endTags:
		return t, nil
	case endManifests:
		if isDigest(t.ref) || tagPattern.MatchString(t.ref) {
			return t, nil
		}
		return target{}, ecosystem.Errorf(ecosystem.CodeNotFound, "the reference is neither a tag nor a sha256 digest")
	case endBlobs, endReferrers:
		if isDigest(t.ref) {
			return t, nil
		}
		return target{}, ecosystem.Errorf(ecosystem.CodeNotFound, "the digest is not sha256 and 64 lower-case hex "+
			"digits")
	}
	return target{}, notFound
}

// cutLast splits s at its last "/" into two parts that are not empty.
func cutLast(s string) (before, after string, ok bool) {
	i := strings.LastIndexByte(s, '/')
	if i <= 0 || i == len(s)-1 {
		return "", "", false
	}
	return s[:i], s[i+1:], true
}

// Parse maps the path after /v2/<mirror>/ to a request. The package is the repository; the version is the tag or the
// digest. A manifest by tag, the tag list, and the referrers are metadata; a manifest or a blob by digest is a file.
func (a *Adapter) Parse(method, path, _ string) (ecosystem.Request, error) {
	// The adapter does not import net/http (docs/concepts/06-architecture.md, the gate rules).
	if method != "GET" && method != "HEAD" {
		return ecosystem.Request{}, ecosystem.Errorf(ecosystem.CodeNotFound, "only pulls are served")
	}
	t, err := parsePath(path)
	if err != nil {
		return ecosystem.Request{}, err
	}
	req := ecosystem.Request{Package: t.repo, Version: t.ref, Path: path}
	switch {
	case t.end == endTags:
		req.Kind, req.Form = ecosystem.KindMetadata, formTags
	case t.end == endReferrers:
		req.Kind, req.Form = ecosystem.KindMetadata, formReferrers
	case t.end == endBlobs:
		req.Kind, req.Form = ecosystem.KindFile, formBlob
	case isDigest(t.ref):
		req.Kind, req.Form = ecosystem.KindFile, ecosystem.FormManifest
	default:
		// A manifest by tag: the core resolves the tag to a digest and serves that manifest.
		req.Kind, req.Form = ecosystem.KindMetadata, ecosystem.FormManifest
	}
	return req, nil
}
