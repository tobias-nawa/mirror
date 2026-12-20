// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package feed

import (
	"time"

	"github.com/tobias-nawa/mirror/internal/upstream"
)

// exportHost serves the OSV export (https://google.github.io/osv.dev/data/, gs://osv-vulnerabilities).
const exportHost = "osv-vulnerabilities.storage.googleapis.com"

// DefaultBaseURL is the root of the OSV export.
const DefaultBaseURL = "https://" + exportHost

// Limits of the client of the export. The export answers without redirects. A request may take 30 minutes: the
// npm archive had 225 MB on 2026-12-19, which takes that long at 125 kB per second. A record has its own limit
// (recordTimeout), and the update its own (Options.UpdateTimeout).
const (
	clientDialTimeout    = 30 * time.Second
	clientTLSTimeout     = 30 * time.Second
	clientHeaderTimeout  = time.Minute
	clientRequestTimeout = 30 * time.Minute
)

// NewClient returns the client that reaches the OSV export: HTTPS to exportHost on a public address only, no
// redirects, and the time limits above. maxArchiveSize is feed.max_archive_size, the largest response; the feed
// limits each list and record further.
func NewClient(maxArchiveSize int64) (*upstream.Client, error) {
	return upstream.New(upstream.Options{
		Targets:               []upstream.Target{{Scheme: "https", Host: exportHost}},
		MaxBytes:              max(maxArchiveSize, maxListSize),
		DialTimeout:           clientDialTimeout,
		TLSHandshakeTimeout:   clientTLSTimeout,
		ResponseHeaderTimeout: clientHeaderTimeout,
		RequestTimeout:        clientRequestTimeout,
		MaxRedirects:          0,
	})
}
