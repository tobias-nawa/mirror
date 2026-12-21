// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package distro

import (
	"strings"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// HTTP status codes (RFC 9110, section 15). The package does not import net/http.
const (
	statusForbidden   = 403
	statusNotFound    = 404
	statusInternal    = 500
	statusBadGateway  = 502
	statusUnavailable = 503
)

// maxMessageBytes bounds the text of an error body. Starting value.
const maxMessageBytes = 1024

// MediaText is the media type of an error answer.
const MediaText = "text/plain; charset=utf-8"

// StatusOf maps a code of docs/concepts/04-policy-model.md to a status. Only not-found gets 404, a block 403, a
// failure of the upstream or of a check 502, and a failure of mirror 503. An unknown code is a bug in mirror, not a
// block.
func StatusOf(code string) int {
	switch code {
	case ecosystem.CodeNotFound:
		return statusNotFound
	case ecosystem.CodeUpstreamUnavailable, ecosystem.CodeSizeLimit, "download-mismatch", "download-invalid",
		ecosystem.CodeFormatUnsupported:
		return statusBadGateway
	case "no-quorum", "policy-unavailable", "feed-unavailable", "audit-unavailable", "storage-full", "blob-damaged",
		"auth-unavailable":
		return statusUnavailable
	case "private-namespace", "deny-list", "malware", "hash-missing", "hash-mismatch", "install-script",
		"external-source", "publish-time-missing", "cooldown-active", "quarantined", "file-host-refused":
		return statusForbidden
	}
	return statusInternal
}

// Reply returns the answer for a block or an error: plain text, "<code>: <message>". The text keeps printable
// ASCII and line feeds only, because a client may write the body to a terminal.
func Reply(code, message string) ecosystem.Reply {
	body := Printable(code+": "+message, maxMessageBytes) + "\n"
	return ecosystem.Reply{Status: StatusOf(code), ContentType: MediaText, Body: []byte(body)}
}

// Printable keeps printable ASCII and line feeds, turns every other byte into a space, and cuts the text to at most
// limit bytes.
func Printable(s string, limit int) string {
	b := []byte(s)
	for i, c := range b {
		if (c < ' ' || c > '~') && c != '\n' {
			b[i] = ' '
		}
	}
	out := strings.TrimSpace(string(b))
	if len(out) > limit {
		out = strings.TrimSpace(out[:limit])
	}
	return out
}
