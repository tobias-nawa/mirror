// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/archive"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/upstream"
)

// Doer sends one request to an upstream. *upstream.Client implements it: it checks every address and redirect and
// limits the size and the time of each response. The core reaches an upstream through nothing else.
type Doer interface {
	Do(req *http.Request) (*http.Response, error)
}

// maxSourceLen bounds a source an adapter names, which comes from upstream metadata. Starting value: twice the
// 2048 bytes the adapters allow for a URL they read.
const maxSourceLen = 4096

// userAgent names mirror to the upstream, without its version: the version tells an attacker which flaws to try.
const userAgent = "mirror"

// fetcher is the ecosystem.Fetcher of one mirror. A source is relative to the upstream URL or absolute; the
// upstream client refuses an absolute source on an origin that is not one of its targets.
//
// TODO(#30): the metadata cache with cache.metadata_ttl and cache.stale_if_down, which keeps a fetched document as
// a blob.
type fetcher struct {
	base *url.URL
	doer Doer
	// timeout bounds the decompression of GetDecoded; zero means DefaultMetadataTimeout.
	timeout time.Duration
}

// Get fetches source and returns the body of a 200 answer. 404 and 410 are ecosystem.ErrNotFound; every other
// answer and every failure is an *ecosystem.Error with its code.
func (f fetcher) Get(ctx context.Context, source, accept string) (io.ReadCloser, error) {
	resp, err := f.do(ctx, http.MethodGet, source, accept)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

// ModTime returns the Last-Modified time of a 200 answer to a HEAD request for source, or zero when the answer has
// none that parses (RFC 9110, section 8.8.2). The Maven adapter reads the publish time of a file this way.
func (f fetcher) ModTime(ctx context.Context, source string) (time.Time, error) {
	resp, err := f.do(ctx, http.MethodHead, source, "")
	if err != nil {
		return time.Time{}, err
	}
	_ = resp.Body.Close()
	t, err := http.ParseTime(resp.Header.Get("Last-Modified"))
	if err != nil {
		return time.Time{}, nil
	}
	return t.UTC(), nil
}

// Head returns the headers of a 200 answer to a HEAD request for source that ecosystem.HeadAnswer names.
func (f fetcher) Head(ctx context.Context, source, accept string) (ecosystem.HeadAnswer, error) {
	resp, err := f.do(ctx, http.MethodHead, source, accept)
	if err != nil {
		return ecosystem.HeadAnswer{}, err
	}
	_ = resp.Body.Close()
	one := func(name string) string {
		if v := resp.Header.Values(name); len(v) == 1 && len(v[0]) <= ecosystem.MaxHeadValue {
			return v[0]
		}
		return ""
	}
	h := ecosystem.HeadAnswer{ContentType: one("Content-Type"), Digest: one("Docker-Content-Digest"), ETag: one("Etag"),
		LastModified: one("Last-Modified"), ContentLength: -1}
	// net/http reads Content-Length into the response and drops a length that does not parse; a HEAD answer keeps
	// the length of its header.
	if resp.ContentLength >= 0 {
		h.ContentLength = resp.ContentLength
	}
	return h, nil
}

// GetDecoded fetches source and returns its content decompressed by internal/archive, at most maxOutput bytes. The
// adapters of Linux distribution formats read a compressed index through it (distro.DecodingFetcher). encoding is
// "plain" or "gzip"; for zstd, xz, and bzip2 it returns an error with the code format-unsupported.
func (f fetcher) GetDecoded(ctx context.Context, source, encoding string, maxOutput int64) (io.ReadCloser, error) {
	if encoding != "plain" && encoding != "gzip" {
		msg := "the upstream compresses this index in a format mirror does not read yet"
		if encoding == "zstd" || encoding == "xz" || encoding == "bzip2" {
			msg = "the upstream compresses this index with " + encoding + ", which mirror does not read yet"
		}
		return nil, &ecosystem.Error{Code: ecosystem.CodeFormatUnsupported, Msg: msg}
	}
	timeout := f.timeout
	if timeout <= 0 {
		timeout = DefaultMetadataTimeout
	}
	// The timeout is a deadline of the context of the fetch, so it also ends a read that waits on the upstream; the
	// clock check of archive runs only between reads.
	ctx, cancel := context.WithTimeout(ctx, timeout)
	body, err := f.Get(ctx, source, "")
	if err != nil {
		cancel()
		return nil, err
	}
	lim := archive.Limits{MaxEntries: 1, MaxEntrySize: maxOutput, MaxTotalSize: maxOutput,
		// A compressed stream is shorter than its content, except for a tiny one; 1 MiB covers the overhead.
		MaxInputSize: maxOutput + 1<<20, MaxDuration: timeout}
	r := io.Reader(io.LimitReader(body, maxOutput+1))
	if encoding == "gzip" {
		if r, err = archive.NewGzipReader(ctx, body, lim); err != nil {
			_ = body.Close()
			cancel()
			return nil, decodeError(err)
		}
	}
	return &decoded{r: r, c: body, cancel: cancel, max: maxOutput}, nil
}

// decoded is the content of a fetched index after decompression. It counts the bytes for the plain encoding, whose
// reader has no limit of its own, and gives every error of internal/archive a code.
type decoded struct {
	r      io.Reader
	c      io.Closer
	cancel context.CancelFunc
	n      int64
	max    int64
}

func (d *decoded) Read(p []byte) (int, error) {
	n, err := d.r.Read(p)
	d.n += int64(n)
	if d.n > d.max {
		return 0, &ecosystem.Error{Code: ecosystem.CodeSizeLimit,
			Msg: fmt.Sprintf("the unpacked index is larger than %d bytes", d.max)}
	}
	if err != nil && err != io.EOF {
		return n, decodeError(err)
	}
	return n, err
}

func (d *decoded) Close() error {
	defer d.cancel()
	return d.c.Close()
}

// decodeError gives an error of a decompression its code: a limit of internal/archive is size-limit, a failure of
// the upstream keeps the code fetchError gives it, and a broken stream is upstream-unavailable. The cause stays in
// Err for the log.
func decodeError(err error) error {
	var le *archive.LimitError
	var re *archive.RuleError
	var ee *ecosystem.Error
	var tooLarge *upstream.TooLargeError
	switch {
	case errors.As(err, &le):
		return &ecosystem.Error{Code: ecosystem.CodeSizeLimit, Msg: "the unpacked index is larger than its limit",
			Err: err}
	case errors.As(err, &ee), errors.As(err, &tooLarge), errors.Is(err, context.DeadlineExceeded):
		return fetchError(err)
	case errors.As(err, &re):
		return &ecosystem.Error{Code: ecosystem.CodeUpstreamUnavailable, Msg: "the compressed index cannot be read",
			Err: err}
	}
	return fetchError(err)
}

func (f fetcher) do(ctx context.Context, method, source, accept string) (*http.Response, error) {
	u, err := resolve(f.base, source)
	if err != nil {
		return nil, &ecosystem.Error{Code: ecosystem.CodeUpstreamUnavailable,
			Msg: "the upstream metadata names a source that is not a URL mirror fetches", Err: err}
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
	if err != nil {
		return nil, &ecosystem.Error{Code: ecosystem.CodeUpstreamUnavailable, Msg: "cannot build the request",
			Err: err}
	}
	req.Header.Set("User-Agent", userAgent)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := f.doer.Do(req)
	if err != nil {
		return nil, fetchError(err)
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return resp, nil
	case http.StatusNotFound, http.StatusGone:
		_ = resp.Body.Close()
		return nil, fmt.Errorf("%s %s: %w", method, u.Redacted(), ecosystem.ErrNotFound)
	}
	_ = resp.Body.Close()
	return nil, ecosystem.Errorf(ecosystem.CodeUpstreamUnavailable, "the upstream answered with status %d",
		resp.StatusCode)
}

// resolve returns the URL of source: relative to base, or absolute. Only http and https URLs with a host and
// without user information pass; the fragment is dropped, as a client never sends it.
func resolve(base *url.URL, source string) (*url.URL, error) {
	if source == "" || len(source) > maxSourceLen {
		return nil, errors.New("the source is empty or too long")
	}
	ref, err := url.Parse(source)
	if err != nil {
		return nil, err
	}
	u := ref
	if !ref.IsAbs() && ref.Host == "" {
		u = base.ResolveReference(ref)
	}
	if (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.Opaque != "" {
		return nil, errors.New("the source is not an http or https URL with a host and without user information")
	}
	u.Fragment, u.RawFragment = "", ""
	return u, nil
}

// fetchError maps a failure of the upstream client to an error with a code. The cause stays in Err for the log; the
// message names no host and no upstream text.
func fetchError(err error) error {
	var tooLarge *upstream.TooLargeError
	var ee *ecosystem.Error
	switch {
	case errors.As(err, &ee):
		return ee
	case errors.As(err, &tooLarge):
		return &ecosystem.Error{Code: ecosystem.CodeSizeLimit,
			Msg: fmt.Sprintf("the upstream answer is larger than %d bytes", tooLarge.Limit), Err: err}
	case errors.Is(err, upstream.ErrUnknownLength):
		return &ecosystem.Error{Code: ecosystem.CodeUpstreamUnavailable, Msg: msgUnknownLength, Err: err}
	case errors.Is(err, context.DeadlineExceeded):
		return &ecosystem.Error{Code: ecosystem.CodeUpstreamUnavailable,
			Msg: "the upstream did not answer in time", Err: err}
	}
	return &ecosystem.Error{Code: ecosystem.CodeUpstreamUnavailable, Msg: "the upstream cannot be reached",
		Err: err}
}

// fileHostAllowed reports whether the core may fetch a file from source, a URL of the metadata (decision 0045):
// from the origin of the upstream, or over https from a host the adapter declares for this public upstream or the
// mirror lists in upstream_file_hosts. Metadata that names any other host is not trusted, whatever hash it states:
// whoever changed the metadata could have changed the hash too.
func (r *request) fileHostAllowed(source string) bool {
	u, err := resolve(r.m.upstream, source)
	if err != nil {
		return false
	}
	up := r.m.upstream
	if u.Scheme == up.Scheme && strings.EqualFold(u.Hostname(), up.Hostname()) && port(u) == port(up) {
		return true
	}
	if u.Scheme != "https" || port(u) != "443" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if slices.Contains(r.m.fileHosts, host) {
		return true
	}
	fh, ok := r.a.(ecosystem.FileHoster)
	return ok && slices.Contains(fh.FileHosts(strings.ToLower(up.Hostname())), host)
}

// port returns the port of u, or the default port of its scheme.
func port(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "http" {
		return "80"
	}
	return "443"
}

// hostRefused is the decision for a file on a host that fileHostAllowed refuses. It is no decision of the policy,
// so no entry, exemption, or dry run lifts it (docs/concepts/04-policy-model.md, "Errors that are not
// decisions").
func hostRefused() policy.Decision {
	return policy.Decision{Action: policy.ActionBlock, Code: policy.Code(codeFileHostRefused)}
}
