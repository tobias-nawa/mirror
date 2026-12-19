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

// Limits of the client of the export. The size limit covers the largest list (see maxListSize); each record is
// limited to MaxRecordSize by the feed. The export answers without redirects.
const (
	clientDialTimeout    = 30 * time.Second
	clientTLSTimeout     = 30 * time.Second
	clientHeaderTimeout  = time.Minute
	clientRequestTimeout = 5 * time.Minute
)

// NewClient returns the client that reaches the OSV export: HTTPS to exportHost on a public address only, no
// redirects, and the size and time limits above.
func NewClient() (*upstream.Client, error) {
	return upstream.New(upstream.Options{
		Targets:               []upstream.Target{{Scheme: "https", Host: exportHost}},
		MaxBytes:              maxListSize,
		DialTimeout:           clientDialTimeout,
		TLSHandshakeTimeout:   clientTLSTimeout,
		ResponseHeaderTimeout: clientHeaderTimeout,
		RequestTimeout:        clientRequestTimeout,
		MaxRedirects:          0,
	})
}
