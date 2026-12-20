// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package gomod is the adapter for Go modules. It speaks the module proxy protocol
// (https://go.dev/ref/mod#goproxy-protocol) toward the go command and toward the upstream proxy.
//
// Requests it answers, after /go/<mirror>/: $module/@v/list, $module/@v/$version.info, $module/@v/$version.mod,
// $module/@v/$version.zip, and $module/@latest. The list, .info, and @latest are metadata; .mod and .zip are the
// files of a version. Every other path is refused without asking the upstream, the checksum database paths under
// sumdb/ included.
package gomod

import (
	"errors"
	"strings"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// Type is the package type name and the first path segment on the repository port.
const Type = "go"

// Hash algorithms that this adapter puts into ecosystem.File.Hashes. Both values are the base64 text after "h1:"
// in a go.sum line (https://go.dev/ref/mod#go-sum-files), the form that internal/archive returns. The adapter
// imports only internal/ecosystem (docs/concepts/06-architecture.md, "Layer rules"), so the core computes them.
const (
	// HashZip is dirhash Hash1 over the files inside the module zip: for each entry, sorted by name, the line
	// "<hex sha256 of the content>  <entry name>\n"; the value is the sha256 of all lines
	// (https://pkg.go.dev/golang.org/x/mod/sumdb/dirhash#Hash1). The core computes it with archive.GoZipHash and
	// the Package and Version of the ecosystem.Version that holds the file, which also checks that every name in
	// the zip starts with "<module>@<version>/".
	HashZip = "h1"
	// HashMod is dirhash Hash1 over one file named "go.mod" with the bytes of the .mod file: the sha256 of the
	// line "<hex sha256 of the file>  go.mod\n". The core computes it with archive.GoModHash from the sha256 it
	// computes anyway.
	HashMod = "h1-go.mod"
)

// Adapter is the Go modules adapter. It is safe for concurrent use.
type Adapter struct {
	sums Sums
}

var _ ecosystem.Adapter = (*Adapter)(nil)

// Options configure an Adapter.
type Options struct {
	// Sums reads the checksum database. Without it, no file has a hash, and the core blocks every .mod and
	// .zip with hash-missing.
	Sums Sums
}

// New returns the adapter.
func New(opts Options) *Adapter {
	return &Adapter{sums: opts.Sums}
}

// Type returns "go".
func (a *Adapter) Type() string { return Type }

// Rewrites is true: the proxy protocol has no signed metadata, so mirror writes the version list itself.
func (a *Adapter) Rewrites() bool { return true }

// endpoint is one of the five requests of the proxy protocol.
type endpoint int

const (
	epList endpoint = iota + 1
	epInfo
	epMod
	epZip
	epLatest
)

// target is a parsed request path.
type target struct {
	ep      endpoint
	module  string // decoded
	version string // decoded; empty for list and latest
	major   string // major version suffix of module
}

// Parse maps a request path to a request. Only GET and HEAD reach a proxy: the go command sends nothing else.
func (a *Adapter) Parse(method, path, accept string) (ecosystem.Request, error) {
	if method != "GET" && method != "HEAD" {
		return ecosystem.Request{}, ecosystem.Errorf(ecosystem.CodeNotFound,
			"a Go module proxy answers GET and HEAD only")
	}
	t, err := parsePath(path)
	if err != nil {
		return ecosystem.Request{}, err
	}
	req := ecosystem.Request{Kind: ecosystem.KindMetadata, Package: t.module, Version: t.version, Path: path}
	switch t.ep {
	case epMod, epZip:
		req.Kind = ecosystem.KindFile
	case epList:
		req.Form = MediaList
	default:
		req.Form = MediaInfo
	}
	return req, nil
}

// The media types of the metadata answers, in ecosystem.Request.Form. The protocol names @v/list a plain text list
// and .info and @latest JSON documents (https://go.dev/ref/mod#goproxy-protocol); proxy.golang.org sends them with
// these types.
const (
	MediaList = "text/plain; charset=utf-8"
	MediaInfo = "application/json"
)

// parsePath splits and checks a path. The module path cannot contain "@" (https://go.dev/ref/mod#go-mod-file-ident),
// so the first "/@" ends it.
func parsePath(path string) (target, error) {
	if len(path) > maxPathLen {
		return target{}, notFound("the path is longer than %d bytes", maxPathLen)
	}
	encMod, rest, ok := strings.Cut(path, "/@")
	if !ok {
		return target{}, notFound("the path is not a request of the Go module proxy protocol")
	}
	mod, ok := unescape(encMod)
	if !ok {
		return target{}, notFound("the module path has an invalid case encoding: write an upper-case letter " +
			"as ! and the lower-case letter")
	}
	major, err := checkModulePath(mod)
	if err != nil {
		return target{}, notFound("the module path is not valid: %v", err)
	}
	t := target{module: mod, major: major}
	switch rest {
	case "latest":
		t.ep = epLatest
		return t, nil
	case "v/list":
		t.ep = epList
		return t, nil
	}
	file, ok := strings.CutPrefix(rest, "v/")
	if !ok {
		return target{}, notFound("the path is not a request of the Go module proxy protocol")
	}
	return parseFile(t, file)
}

// parseFile parses "$version.info", "$version.mod", or "$version.zip".
func parseFile(t target, file string) (target, error) {
	dot := strings.LastIndexByte(file, '.')
	if dot < 0 {
		return target{}, notFound("the path is not a request of the Go module proxy protocol")
	}
	switch file[dot+1:] {
	case "info":
		t.ep = epInfo
	case "mod":
		t.ep = epMod
	case "zip":
		t.ep = epZip
	default:
		return target{}, notFound("the path is not a request of the Go module proxy protocol")
	}
	ver, ok := unescape(file[:dot])
	if !ok {
		return target{}, notFound("the version has an invalid case encoding")
	}
	v, ok := parseVersion(ver)
	if !ok {
		return target{}, notFound("the version is not a canonical semantic version such as v1.2.3; mirror " +
			"does not resolve branch, tag, or commit names")
	}
	if !checkMajor(v, ver, t.major) {
		return target{}, notFound("version %s does not match the major version of module %s", ver, t.module)
	}
	t.version = ver
	return t, nil
}

// source is the upstream path of a request, built from the checked values, never from the client's bytes.
func (t target) source() string {
	base := escape(t.module) + "/@"
	switch t.ep {
	case epList:
		return base + "v/list"
	case epLatest:
		return base + "latest"
	}
	return base + "v/" + escape(t.version) + "." + t.ext()
}

func (t target) ext() string {
	switch t.ep {
	case epMod:
		return "mod"
	case epZip:
		return "zip"
	}
	return "info"
}

// with returns the target of another endpoint of the same module and version.
func (t target) with(ep endpoint, version string) target {
	t.ep, t.version = ep, version
	return t
}

func notFound(format string, args ...any) error {
	return ecosystem.Errorf(ecosystem.CodeNotFound, format, args...)
}

// reparse parses the path of a request that Parse returned. The adapter trusts no other field of it.
func reparse(req ecosystem.Request) (target, error) {
	t, err := parsePath(req.Path)
	if err != nil {
		return target{}, err
	}
	if t.module != req.Package || t.version != req.Version {
		return target{}, errors.New("gomod: the request does not match its path")
	}
	return t, nil
}
