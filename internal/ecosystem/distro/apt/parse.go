// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package apt

import (
	"strings"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/ecosystem/distro"
)

// The names of the repository metadata (Debian repository format, "Release files"). InRelease is the clearsigned
// Release file; Release.gpg is the detached signature of Release.
const (
	inReleaseName = "InRelease"
	releaseName   = "Release"
	signatureName = "Release.gpg"
	distsDir      = "dists"
	byHashDir     = "by-hash"
)

// flatIndexes are the index names apt reads from a flat repository, the folder of a sources.list entry whose suite
// ends in "/" (sources.list(5)). Every other file outside dists/ is refused without asking the upstream.
var flatIndexes = map[string]bool{"Packages": true, "Sources": true}

// Parse maps a request path to a request. apt reads a repository with GET only; HEAD is the same request without a
// body.
func (a *Adapter) Parse(method, path, _ string) (ecosystem.Request, error) {
	if method != "GET" && method != "HEAD" {
		return ecosystem.Request{}, notFound("an APT repository answers GET and HEAD only")
	}
	if err := distro.CheckPath(path); err != nil {
		return ecosystem.Request{}, ecosystem.Errorf(ecosystem.CodeNotFound, "%v", err)
	}
	_, name := splitPath(path)
	switch {
	case name == inReleaseName || name == releaseName:
		return ecosystem.Request{Kind: ecosystem.KindMetadata, Path: path, Form: MediaRelease}, nil
	case name == signatureName:
		return ecosystem.Request{Kind: ecosystem.KindMetadata, Path: path, Form: MediaSignature}, nil
	case isPackageFile(name):
		return ecosystem.Request{Kind: ecosystem.KindFile, Path: path}, nil
	case len(releaseDirs(path)) > 0:
		return ecosystem.Request{Kind: ecosystem.KindFile, Package: IndexPackage, Path: path}, nil
	}
	return ecosystem.Request{}, notFound("the path names neither repository metadata, an index, nor a package")
}

// isPackageFile reports whether name is the name of a binary package: .deb, or .udeb for the installer.
func isPackageFile(name string) bool {
	for _, ext := range []string{".deb", ".udeb"} {
		if strings.HasSuffix(name, ext) && len(name) > len(ext) {
			return true
		}
	}
	return false
}

// splitPath returns the folder of a checked path, with its trailing "/", and the file name.
func splitPath(p string) (string, string) {
	i := strings.LastIndexByte(p, '/')
	return p[:i+1], p[i+1:]
}

// releaseDirs returns the folders in which the Release file of the index at p may be, in the order the adapter asks
// them. Below dists/ the suite folder dists/<suite>/ comes first, where the Debian repository format puts the
// Release file, then the folders below it from the one of the index up, at most maxReleaseDepth in all: a suite
// may hold a per-component Release file without checksums. A flat repository keeps its Release file next to its
// indexes. Any other path has none.
func releaseDirs(p string) []string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		if s != distsDir || i+2 >= len(segs) {
			continue
		}
		suite := strings.Join(segs[:i+2], "/") + "/"
		out := []string{suite}
		for _, d := range distro.Dirs(p, maxReleaseDepth) {
			if len(d) <= len(suite) || len(out) >= maxReleaseDepth {
				break
			}
			out = append(out, d)
		}
		return out
	}
	dir, name := splitPath(p)
	stem, _, _ := strings.Cut(name, ".")
	if flatIndexes[stem] {
		return []string{dir}
	}
	return nil
}
