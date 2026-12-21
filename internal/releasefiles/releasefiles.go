// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package releasefiles fetches the files of a release of mirror: online from the release page through the
// SSRF-safe client, or from a folder (docs/concepts/15-updates.md). It checks nothing but sizes; the package
// release checks the bytes.
package releasefiles

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/tobias-nawa/mirror/internal/release"
	"github.com/tobias-nawa/mirror/internal/upstream"
)

// Hosts of the release page. GitHub answers a download of a release asset with a redirect to assetHost, the host
// it documents for release assets (https://docs.github.com/en/actions/reference/runners/self-hosted-runners).
const (
	pageHost  = "github.com"
	assetHost = "release-assets.githubusercontent.com"
	// BaseURL is the release page of mirror.
	BaseURL = "https://" + pageHost + "/tobias-nawa/mirror/releases"
)

// The names of the signed files in the folder of a release.
const (
	ManifestName    = "release-manifest"
	TimestampName   = "release-timestamp"
	signatureSuffix = ".sig"
	userAgent       = "mirror"
	maxProgram      = 256 << 20
	clientRedirects = 3
	dialTimeout     = 30 * time.Second // the dial timeout of http.DefaultTransport
	tlsTimeout      = 10 * time.Second // the TLS handshake timeout of http.DefaultTransport
	headerTimeout   = 30 * time.Second
	signedTimeout   = time.Minute
	programTimeout  = 30 * time.Minute // 256 MiB at 150 kB per second
)

// ErrNotFound is a file that the release folder does not hold. For the timestamp it is no error of the fetch: the
// check reports the newest release as unknown.
var ErrNotFound = errors.New("the release folder has no such file")

// Doer sends one HTTP request. The *upstream.Client of NewClient is the one mirror uses; tests pass a client that
// reaches a test server.
type Doer interface {
	Do(req *http.Request) (*http.Response, error)
}

// NewClient returns the client of the release page: HTTPS to github.com and to the asset host only, on public
// addresses, with at most 3 redirects between them, no cookie, and the size of the largest program as its limit.
func NewClient() (*upstream.Client, error) {
	return upstream.New(upstream.Options{
		Targets:               []upstream.Target{{Scheme: "https", Host: pageHost}, {Scheme: "https", Host: assetHost}},
		MaxBytes:              maxProgram,
		DialTimeout:           dialTimeout,
		TLSHandshakeTimeout:   tlsTimeout,
		ResponseHeaderTimeout: headerTimeout,
		RequestTimeout:        programTimeout,
		MaxRedirects:          clientRedirects,
	})
}

// Source is where the files of one release come from.
type Source interface {
	// Signed returns the manifest, the timestamp, and their signatures. A missing timestamp or its signature
	// leaves both empty; any other failure is an error of the fetch.
	Signed(ctx context.Context) (release.Input, error)
	// Open returns a file of the release by its name in the manifest, read up to limit bytes and one more.
	Open(ctx context.Context, name string, limit int64) (io.ReadCloser, error)
	// String names the source in messages.
	String() string
}

// Online reads the release page. Tag is empty for the newest release (releases/latest/download), or the tag that a
// person named with --version (releases/download/<tag>), whose timestamp is not fetched: a named version skips the
// freshness.
type Online struct {
	Client Doer
	// Base is BaseURL; a test sets the URL of its server.
	Base string
	Tag  string
}

func (o Online) folder() (string, error) {
	if o.Tag == "" {
		return o.Base + "/latest/download/", nil
	}
	if err := release.CheckTag(o.Tag); err != nil {
		return "", err
	}
	return o.Base + "/download/" + o.Tag + "/", nil
}

func (o Online) String() string {
	f, err := o.folder()
	if err != nil {
		return o.Base
	}
	return f
}

// Signed fetches the four signed files.
func (o Online) Signed(ctx context.Context) (release.Input, error) {
	var in release.Input
	var err error
	if in.Manifest, err = o.small(ctx, ManifestName, release.MaxManifest); err != nil {
		return release.Input{}, err
	}
	if in.ManifestSig, err = o.small(ctx, ManifestName+signatureSuffix, release.MaxSignature); err != nil {
		return release.Input{}, err
	}
	if o.Tag != "" {
		return in, nil
	}
	in.Timestamp, in.TimestampSig, err = optional(func(name string, limit int64) ([]byte, error) {
		return o.small(ctx, name, limit)
	})
	return in, err
}

// small reads a signed file whole, up to limit bytes.
func (o Online) small(ctx context.Context, name string, limit int64) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, signedTimeout)
	defer cancel()
	body, err := o.Open(ctx, name, limit)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	return readLimited(body, name, limit)
}

// Open sends a GET with the User-Agent mirror and nothing else that names the installation.
func (o Online) Open(ctx context.Context, name string, limit int64) (io.ReadCloser, error) {
	folder, err := o.folder()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, folder+name, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := o.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", name, err)
	}
	switch {
	case resp.StatusCode == http.StatusNotFound:
		resp.Body.Close()
		return nil, fmt.Errorf("fetch %s: %w", name, ErrNotFound)
	case resp.StatusCode != http.StatusOK:
		resp.Body.Close()
		return nil, fmt.Errorf("fetch %s: the release page answered %d", name, resp.StatusCode)
	case resp.ContentLength > limit:
		resp.Body.Close()
		return nil, fmt.Errorf("fetch %s: it has %d bytes, more than %d", name, resp.ContentLength, limit)
	}
	return limitedBody{io.LimitReader(resp.Body, limit+1), resp.Body}, nil
}

type limitedBody struct {
	io.Reader
	io.Closer
}

// Folder reads the copy of a release folder of `mirror update --from`.
type Folder struct {
	Dir string
}

func (f Folder) String() string { return f.Dir }

// Signed reads the four signed files from the folder.
func (f Folder) Signed(ctx context.Context) (release.Input, error) {
	var in release.Input
	var err error
	if in.Manifest, err = f.small(ctx, ManifestName, release.MaxManifest); err != nil {
		return release.Input{}, err
	}
	if in.ManifestSig, err = f.small(ctx, ManifestName+signatureSuffix, release.MaxSignature); err != nil {
		return release.Input{}, err
	}
	in.Timestamp, in.TimestampSig, err = optional(func(name string, limit int64) ([]byte, error) {
		return f.small(ctx, name, limit)
	})
	return in, err
}

func (f Folder) small(ctx context.Context, name string, limit int64) ([]byte, error) {
	r, err := f.Open(ctx, name, limit)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return readLimited(r, name, limit)
}

// Open opens a file of the folder by a name from the manifest or a fixed name; neither holds a separator. It refuses
// anything but a regular file before it opens it, since opening a named pipe waits for a writer, and opens without
// following a link where the system allows it, so a file swapped in between does not count either.
func (f Folder) Open(_ context.Context, name string, limit int64) (io.ReadCloser, error) {
	if !filepath.IsLocal(name) || filepath.Base(name) != name {
		return nil, fmt.Errorf("the file name %q is not a plain name", name)
	}
	path := filepath.Join(f.Dir, name)
	before, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("read %s: %w", name, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("read %s: it is not a regular file", name)
	}
	file, err := os.OpenFile(path, os.O_RDONLY|openFlags, 0)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	info, err := file.Stat()
	if err == nil && (!info.Mode().IsRegular() || !os.SameFile(before, info)) {
		err = errors.New("it changed while it was opened")
	}
	if err != nil {
		file.Close()
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	return limitedBody{io.LimitReader(file, limit+1), file}, nil
}

// optional reads the timestamp and its signature. When either is missing both stay empty, so the freshness check
// reports the newest release as unknown.
func optional(read func(name string, limit int64) ([]byte, error)) ([]byte, []byte, error) {
	ts, err := read(TimestampName, release.MaxTimestamp)
	if errors.Is(err, ErrNotFound) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	sig, err := read(TimestampName+signatureSuffix, release.MaxSignature)
	if errors.Is(err, ErrNotFound) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	return ts, sig, nil
}

func readLimited(r io.Reader, name string, limit int64) ([]byte, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("read %s: it has more than %d bytes", name, limit)
	}
	return b, nil
}
