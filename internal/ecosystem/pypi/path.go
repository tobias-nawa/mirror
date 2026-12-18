// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package pypi

import (
	"errors"
	"strings"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// Limits on a request path. The specifications set none.
const (
	// maxPathLen bounds the request path after /pypi/<mirror>/: a project name, a file name, and the prefixes.
	maxPathLen = 1024
	// maxNameLen bounds a project name. Starting value.
	maxNameLen = 256
	// maxFilenameLen: pip saves a file under its name, and ext4, NTFS, and APFS take at most 255 bytes in one
	// name. The longest file name on the botocore page of pypi.org had 38 bytes on 2026-12-18.
	maxFilenameLen = 255
)

// The path prefixes of the requests. The project list and the project pages sit where pip expects them below
// the index URL .../simple/ (https://packaging.python.org/en/latest/specifications/simple-repository-api/).
// Files get their own prefix, so no file name can be read as a project page.
const (
	simplePrefix   = "simple/"
	filesPrefix    = "files/"
	metadataSuffix = ".metadata"
)

// endpoint is one kind of request.
type endpoint int

const (
	epRoot endpoint = iota + 1
	epProject
	epFile
	epCoreMetadata
)

// target is a parsed request path.
type target struct {
	ep       endpoint
	project  string // normalized; empty for the project list
	filename string // the distribution file, also for its core metadata
	version  string // the normal form of the version of filename
}

// path is the request path of t, built from the checked values.
func (t target) path() string {
	switch t.ep {
	case epRoot:
		return simplePrefix
	case epProject:
		return simplePrefix + t.project + "/"
	case epCoreMetadata:
		return filesPrefix + t.project + "/" + t.filename + metadataSuffix
	}
	return filesPrefix + t.project + "/" + t.filename
}

// Parse maps a request path to a request. Only GET and HEAD reach an index: pip and uv send nothing else to it.
// For a metadata request, Form is the media type of the answer, chosen from accept.
func (a *Adapter) Parse(method, path, accept string) (ecosystem.Request, error) {
	if method != "GET" && method != "HEAD" {
		return ecosystem.Request{}, notFound("a Python package index answers GET and HEAD only")
	}
	t, err := a.parsePath(path)
	if err != nil {
		return ecosystem.Request{}, err
	}
	req := ecosystem.Request{Kind: ecosystem.KindFile, Package: t.project, Version: t.version, Path: path}
	if t.ep == epRoot || t.ep == epProject {
		req.Kind = ecosystem.KindMetadata
		req.Form = negotiate(accept)
	}
	return req, nil
}

// parsePath splits and checks a path.
func (a *Adapter) parsePath(path string) (target, error) {
	if len(path) > maxPathLen {
		return target{}, notFound("the path is longer than %d bytes", maxPathLen)
	}
	if path == simplePrefix {
		return target{ep: epRoot}, nil
	}
	if rest, ok := strings.CutPrefix(path, simplePrefix); ok {
		return a.parseProject(rest)
	}
	if rest, ok := strings.CutPrefix(path, filesPrefix); ok {
		return a.parseFile(rest)
	}
	return target{}, notFound("the path is not a request of the simple repository API")
}

// parseProject parses "<project>/". The specification lets a repository redirect a name that is not normalized,
// and requires the client to ask for the normalized one; mirror refuses it, so one project has one path.
func (a *Adapter) parseProject(rest string) (target, error) {
	project, ok := strings.CutSuffix(rest, "/")
	if !ok || strings.Contains(project, "/") {
		return target{}, notFound("a project page is simple/<project>/, with a slash at the end")
	}
	if validProject(project) {
		return target{ep: epProject, project: project}, nil
	}
	if n, err := a.normalize(project); err == nil && validProject(n) {
		return target{}, notFound("the project name is not normalized: ask for simple/%s/", n)
	}
	return target{}, notFound("the project name is not a valid Python project name")
}

// parseFile parses "<project>/<filename>" and "<project>/<filename>.metadata".
func (a *Adapter) parseFile(rest string) (target, error) {
	project, file, ok := strings.Cut(rest, "/")
	if !ok || !validProject(project) {
		return target{}, notFound("a file path is files/<normalized project>/<file name>")
	}
	t := target{ep: epFile, project: project, filename: file}
	if name, ok := strings.CutSuffix(file, metadataSuffix); ok {
		t.ep, t.filename = epCoreMetadata, name
	}
	v, err := a.fileVersion(project, t.filename)
	if err != nil {
		return target{}, notFound("the file name is not a distribution of project %s: %v", project, err)
	}
	t.version = v.normal
	return t, nil
}

// validProject reports a normalized, valid project name: ASCII letters and digits in runs, joined by single
// dashes. Normalizing a valid name gives this form (https://peps.python.org/pep-0503/#normalized-names, and
// https://packaging.python.org/en/latest/specifications/name-normalization/ for the valid names).
func validProject(s string) bool {
	if s == "" || len(s) > maxNameLen || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'a' <= c && c <= 'z', '0' <= c && c <= '9':
		case c == '-' && s[i-1] != '-':
		default:
			return false
		}
	}
	return true
}

func notFound(format string, args ...any) error {
	return ecosystem.Errorf(ecosystem.CodeNotFound, format, args...)
}

// reparse parses the path of a request that Parse returned. The adapter trusts no other field of it.
func (a *Adapter) reparse(req ecosystem.Request) (target, error) {
	t, err := a.parsePath(req.Path)
	if err != nil {
		return target{}, err
	}
	if t.project != req.Package || t.version != req.Version {
		return target{}, errors.New("pypi: the request does not match its path")
	}
	return t, nil
}
