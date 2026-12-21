// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package rpm

import (
	"strings"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/ecosystem/distro"
)

// The folder and the names of the repository metadata (createrepo_c(8)). repomd.xml.asc is the detached signature
// that dnf checks with repo_gpgcheck, repomd.xml.key a key that some repositories publish next to it.
const (
	repodataDir = "repodata/"
	repomdName  = "repomd.xml"
	ascName     = "repomd.xml.asc"
	keyName     = "repomd.xml.key"
	rpmSuffix   = ".rpm"
)

// Parse maps a request path to a request. dnf reads a repository with GET only; HEAD is the same request without a
// body.
func (a *Adapter) Parse(method, path, accept string) (ecosystem.Request, error) {
	if method != "GET" && method != "HEAD" {
		return ecosystem.Request{}, notFound("an RPM repository answers GET and HEAD only")
	}
	if err := distro.CheckPath(path); err != nil {
		return ecosystem.Request{}, ecosystem.Errorf(ecosystem.CodeNotFound, "%v", err)
	}
	dir, name := splitPath(path)
	if dir == repodataDir || strings.HasSuffix(dir, "/"+repodataDir) {
		switch name {
		case repomdName:
			return ecosystem.Request{Kind: ecosystem.KindMetadata, Path: path, Form: MediaRepomd}, nil
		case ascName:
			return ecosystem.Request{Kind: ecosystem.KindMetadata, Path: path, Form: MediaSignature}, nil
		case keyName:
			return ecosystem.Request{Kind: ecosystem.KindMetadata, Path: path, Form: MediaKeys}, nil
		}
		return ecosystem.Request{Kind: ecosystem.KindFile, Package: RepodataPackage, Path: path}, nil
	}
	if strings.HasSuffix(name, rpmSuffix) && len(name) > len(rpmSuffix) {
		return ecosystem.Request{Kind: ecosystem.KindFile, Path: path}, nil
	}
	return ecosystem.Request{}, notFound("the path names neither repository metadata nor an .rpm file")
}

// splitPath returns the folder of a checked path, with its trailing "/", and the file name.
func splitPath(p string) (string, string) {
	i := strings.LastIndexByte(p, '/')
	return p[:i+1], p[i+1:]
}

// repositoryOf returns the repository folder of a path in repodata/: the part before "repodata/".
func repositoryOf(p string) string {
	dir, _ := splitPath(p)
	return strings.TrimSuffix(dir, repodataDir)
}
