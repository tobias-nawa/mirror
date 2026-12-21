// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package ecosystem holds the interface that every package type implements and the types of a package request
// (docs/concepts/06-architecture.md, "The adapter interface"). It knows no single package type.
//
// An adapter parses hostile input. It reaches an upstream only through a Fetcher that the core gives it, and it
// never sees the bytes of a package file: the core fetches, hashes, and stores those itself.
package ecosystem

import (
	"context"
	"io"
	"time"
)

// Adapter is one package type, such as Go modules or npm. Its methods must be safe for concurrent use.
type Adapter interface {
	// Type is the first path segment on the repository port, for example "npm".
	Type() string

	// Rewrites is false when the upstream signs its metadata. The core then serves Metadata.Raw unchanged and
	// never calls Render.
	Rewrites() bool

	// Parse maps the path after /<type>/<name>/ to a request, with no I/O. path is the decoded URL path, so a
	// percent-encoded byte arrives as that byte. An unknown path is an error with the code CodeNotFound, and no
	// upstream is asked.
	Parse(method, path, accept string) (Request, error)

	// Metadata fetches, through f only, the documents that answer req and parses them. An error carries a code
	// (see Error); an error without one is an upstream-unavailable error.
	Metadata(ctx context.Context, f Fetcher, req Request) (Metadata, error)

	// Render writes the metadata in the form req asks for, without the versions in hidden, and with file URLs
	// that point to base, the URL of this mirror. A key of hidden is a version, or the Path of a file that the
	// core blocks on its own (see File.Published). It returns ErrHidden, and writes nothing, when every version
	// or file the answer could name is hidden. The core then answers with the block of the newest hidden version.
	Render(w io.Writer, req Request, md Metadata, hidden map[string]bool, base string) error

	// Refuse returns the answer for a block or an error, in the form the client of this type shows it. code is a
	// reason code or an error code of docs/concepts/04-policy-model.md, and message is the text for the user.
	Refuse(req Request, code, message string) Reply
}

// FileHoster is an Adapter whose known public upstream serves its files from other hosts than its metadata. The
// core fetches a file that the metadata names only from the host of the upstream, from these hosts, and from the
// hosts the mirror lists in upstream_file_hosts (decision 0045).
type FileHoster interface {
	// FileHosts returns the hosts, in lower case, from which the public upstream on host serves its files over
	// https. It returns nil for any other upstream. Each host has a source in the adapter.
	FileHosts(host string) []string
}

// Kind says whether a request asks for metadata or for a package file.
type Kind int

// The kinds of a request. The zero value is not a kind, so a Request that Parse did not fill is never valid.
const (
	KindMetadata Kind = iota + 1
	KindFile
)

// Request is a parsed package request.
type Request struct {
	Kind    Kind
	Package string // empty when the metadata covers a whole repository
	Version string // empty when the request names no version, as a version list does
	Path    string // what the client asked for, after /<type>/<name>/
	// Form is the variant of the metadata the client asked for; empty when the type has one form. An adapter
	// that serves several media types sets it to the media type of the answer, which the core sends as the
	// Content-Type.
	Form string
	// AnonymousPull is true when the mirror serves pulls without a token (mirrors.<name>.pull_without_token). The
	// core sets it after Parse; Parse leaves it false. An adapter whose client must be told to send a token reads
	// it. The core checks the token on every request either way.
	AnonymousPull bool
	// Private is true when the package is private to this installation: its name is in a private namespace this
	// mirror serves, or the mirror reaches its upstream with credentials. The core sets it after Parse; Parse leaves
	// it false. An adapter sends nothing about a private package to a public service, such as the Go checksum
	// database (decision 0042).
	Private bool
	// Mirror and Upstream are the name of the mirror and its upstream URL. The core sets them after Parse; Parse
	// leaves them empty. One adapter serves every mirror of its type, so an adapter that keeps state about an
	// upstream between requests keys it by both.
	Mirror, Upstream string
}

// Metadata is what an adapter read from the upstream for one request.
type Metadata struct {
	Raw      []byte    // the upstream document, byte for byte
	Versions []Version // every version the document lists
}

// Version is one version of a package with its publish time and its files.
type Version struct {
	Package, Version string
	Published        time.Time // zero when the upstream gives none
	// Files is nil when the document that was read lists no files of the version, as a version list does. The
	// files are then read and checked on the request for a file.
	Files []File
	// InstallScript is true when the metadata says that installing the version runs code of the package
	// (check 5 of docs/concepts/04-policy-model.md). Only package types with such a flag set it.
	InstallScript bool
	// ExternalSources is true when installing the version makes the client fetch code that does not come through
	// mirror, such as a dependency from a git repository or a URL. Only package types with such a field set it.
	ExternalSources bool
}

// File is one file of a version.
type File struct {
	Path   string // where a client asks for the file
	Source string // where the core fetches it: relative to the upstream URL, or absolute
	Hashes []Hash // algorithm and value, as the upstream metadata or a trusted log states them
	// Published is the publish time of this file, where the package type states one per file, as PyPI does with
	// upload-time. The core then decides the age checks for each file and hides a blocked file by its Path
	// (docs/concepts/04-policy-model.md). Zero means Version.Published decides.
	Published time.Time
}

// Hash is one stated hash of a file. The algorithm names how the core computes the value; an adapter documents
// each name it uses.
type Hash struct {
	Algorithm string
	Value     string
}

// Reply is a complete answer to a client that the core sends as it is.
type Reply struct {
	Status      int
	ContentType string
	Body        []byte
	// Notice is one line of printable ASCII that the client prints to its user when it finds it in the response
	// header NoticeHeader, for a client that ignores the body of an error answer, as NuGet prints X-NuGet-Warning.
	// The core sends only the headers on its fixed list, today X-NuGet-Warning; any other name is a bug in the
	// adapter, and the client gets 500. It leaves the header out when Notice is empty or not one line of ASCII.
	NoticeHeader, Notice string
}

// Fetcher is the only way an adapter reaches an upstream. The core implements it on internal/upstream and adds the
// metadata cache, the limits, the credentials, and, where the adapter asks for it, decompression through
// internal/archive. It must be safe for concurrent use: an adapter may fetch several documents at once. An
// absolute source on another origin than the upstream URL gets no upstream credentials.
//
// When the upstream answers that the document does not exist, Get returns an error for which
// errors.Is(err, ErrNotFound) is true. Every other failure is an error of the core, which the adapter returns
// as it is.
type Fetcher interface {
	Get(ctx context.Context, source, accept string) (io.ReadCloser, error)
}
