// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package nuget

import (
	"errors"
	"strings"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// Limits on a request path.
const (
	// maxIDLen is the longest package ID nuget.org takes (https://learn.microsoft.com/nuget/reference/nuspec#id).
	maxIDLen = 100
	// maxVersionLen bounds a version. nuget.org takes at most 64 characters
	// (https://learn.microsoft.com/nuget/reference/nuspec#version). Starting value.
	maxVersionLen = 256
	// maxPathLen: "flat/", an ID and a version twice, and ".nupkg".
	maxPathLen = 2*maxIDLen + 2*maxVersionLen + 32
)

// The paths of mirror. The names of the two prefixes are mirror's own: a client finds them in the service index.
const (
	serviceIndex       = "index.json"
	flatPrefix         = "flat/"
	registrationPrefix = "registration/"
	indexName          = "index.json"
)

// endpoint is one kind of request.
type endpoint int

const (
	epService endpoint = iota + 1
	epVersions
	epPackage
	epRegistration
)

// target is a parsed request path.
type target struct {
	ep      endpoint
	id      string // normalized; empty for the service index
	version string // the key; empty unless ep is epPackage
}

// path is the request path of t, built from the checked values.
func (t target) path() string {
	switch t.ep {
	case epService:
		return serviceIndex
	case epVersions:
		return flatPrefix + t.id + "/" + indexName
	case epRegistration:
		return registrationPrefix + t.id + "/" + indexName
	}
	return nupkgPath(t.id, t.version)
}

// nupkgPath is the path of a .nupkg in the flat container
// (https://learn.microsoft.com/nuget/api/package-base-address-resource#download-package-content-nupkg).
func nupkgPath(id, version string) string {
	return flatPrefix + id + "/" + version + "/" + id + "." + version + ".nupkg"
}

// Parse maps a request path to a request. The resources mirror offers answer GET and HEAD only
// (https://learn.microsoft.com/nuget/api/package-base-address-resource#http-methods); a push uses PUT, which a
// mirror does not answer.
func (a *Adapter) Parse(method, path, accept string) (ecosystem.Request, error) {
	if method != "GET" && method != "HEAD" {
		return ecosystem.Request{}, notFound("a NuGet mirror answers GET and HEAD only")
	}
	t, err := a.parsePath(path)
	if err != nil {
		return ecosystem.Request{}, err
	}
	if t.ep == epPackage {
		return ecosystem.Request{Kind: ecosystem.KindFile, Package: t.id, Version: t.version, Path: path}, nil
	}
	return ecosystem.Request{Kind: ecosystem.KindMetadata, Package: t.id, Version: t.version, Path: path,
		Form: MediaJSON}, nil
}

// parsePath splits and checks a path.
func (a *Adapter) parsePath(path string) (target, error) {
	if len(path) > maxPathLen {
		return target{}, notFound("the path is longer than %d bytes", maxPathLen)
	}
	if path == serviceIndex {
		return target{ep: epService}, nil
	}
	if rest, ok := strings.CutPrefix(path, registrationPrefix); ok {
		id, ok := strings.CutSuffix(rest, "/"+indexName)
		if !ok || strings.Contains(id, "/") {
			return target{}, notFound("the package metadata of a package is registration/<id>/index.json")
		}
		return a.withID(target{ep: epRegistration}, id)
	}
	rest, ok := strings.CutPrefix(path, flatPrefix)
	if !ok {
		return target{}, notFound("the path is not a request of the NuGet API that mirror offers; " +
			"the client finds them in index.json")
	}
	return a.parseFlat(rest)
}

// parseFlat parses a path in the flat container: "<id>/index.json" or "<id>/<version>/<id>.<version>.nupkg".
func (a *Adapter) parseFlat(rest string) (target, error) {
	segs := strings.Split(rest, "/")
	switch {
	case len(segs) == 2 && segs[1] == indexName:
		return a.withID(target{ep: epVersions}, segs[0])
	case len(segs) == 3 && segs[2] == segs[0]+".nuspec":
		return target{}, notFound("mirror serves the .nuspec only inside the .nupkg, from which the client reads it")
	case len(segs) != 3:
		return target{}, notFound("a path in flat/ is <id>/index.json or <id>/<version>/<id>.<version>.nupkg")
	}
	t, err := a.withID(target{ep: epPackage}, segs[0])
	if err != nil {
		return target{}, err
	}
	if segs[2] != segs[0]+"."+segs[1]+".nupkg" {
		return target{}, notFound("the file name is not <id>.<version>.nupkg of the folder it is in")
	}
	k, ok := a.key(segs[1])
	if !ok || k != segs[1] {
		return target{}, notFound("the version in the path is not a normalized NuGet version in lower case")
	}
	t.version = k
	return t, nil
}

// withID checks the ID of a path: the client sends it in lower case
// (https://learn.microsoft.com/nuget/api/package-base-address-resource#enumerate-package-versions), so mirror takes
// only the normalized form, and one package has one path.
func (a *Adapter) withID(t target, id string) (target, error) {
	if n, err := a.normalize(id); err == nil && n == id && validID(id) {
		t.id = id
		return t, nil
	}
	if n, err := a.normalize(id); err == nil && validID(n) {
		return target{}, notFound("the package ID in the path is not in lower case: the client asks for %s", n)
	}
	return target{}, notFound("the path holds no valid NuGet package ID")
}

// validID checks the characters of a normalized ID before it reaches the normalizer or a URL: lower-case ASCII
// letters, digits, "_", and "." and "-" between them, so no ID is "." or "..", holds a "/", or needs escaping.
func validID(s string) bool {
	if s == "" || len(s) > maxIDLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'a' <= c && c <= 'z', '0' <= c && c <= '9', c == '_':
		case (c == '.' || c == '-') && i > 0 && i < len(s)-1 && s[i-1] != '.' && s[i-1] != '-':
		default:
			return false
		}
	}
	return true
}

// reparse parses the path of a request that Parse returned. The adapter trusts no other field of it.
func (a *Adapter) reparse(req ecosystem.Request) (target, error) {
	t, err := a.parsePath(req.Path)
	if err != nil {
		return target{}, err
	}
	if t.id != req.Package || t.version != req.Version {
		return target{}, errors.New("nuget: the request does not match its path")
	}
	return t, nil
}
