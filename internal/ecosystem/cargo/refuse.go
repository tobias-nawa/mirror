// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package cargo

import (
	"strings"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// HTTP status codes (RFC 9110, section 15). The adapter does not import net/http.
const (
	statusForbidden   = 403
	statusNotFound    = 404
	statusInternal    = 500
	statusBadGateway  = 502
	statusUnavailable = 503
)

// maxMessageBytes bounds the text of an error body. Starting value.
const maxMessageBytes = 1024

// statusOf maps a code of docs/concepts/04-policy-model.md to a status. Only not-found gets 404: cargo reads 404,
// 410, and 451 on an index file as "this crate does not exist" (registry-index.html, "Nonexistent Crates"). A block
// gets 403, which cargo reports as a failed request with the body. cargo retries a 5xx answer, so 502 and 503 are
// for failures that can pass. An unknown code is a bug in mirror, not a block.
func statusOf(code string) int {
	switch code {
	case ecosystem.CodeNotFound:
		return statusNotFound
	case ecosystem.CodeUpstreamUnavailable, ecosystem.CodeSizeLimit, "download-mismatch",
		"download-invalid", ecosystem.CodeFormatUnsupported:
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

// Refuse returns the answer for a block or an error: plain text, "<code>: <message>", which cargo prints below
// the status of a failed index or download request. The text keeps printable ASCII and line feeds only: cargo
// writes the body to the terminal as it is, so a control character would reach the terminal.
func (a *Adapter) Refuse(req ecosystem.Request, code, message string) ecosystem.Reply {
	body := printable(code+": "+message, maxMessageBytes) + "\n"
	return ecosystem.Reply{Status: statusOf(code), ContentType: MediaIndex, Body: []byte(body)}
}

// printable keeps printable ASCII and line feeds, turns every other byte into a space, trims each line, and cuts the
// text to at most limit bytes.
func printable(s string, limit int) string {
	b := []byte(s)
	for i, c := range b {
		if (c < ' ' || c > '~') && c != '\n' {
			b[i] = ' '
		}
	}
	lines := strings.Split(string(b), "\n")
	for i, l := range lines {
		lines[i] = strings.TrimSpace(l)
	}
	out := strings.TrimSpace(strings.Join(lines, "\n"))
	if len(out) > limit {
		out = strings.TrimSpace(out[:limit])
	}
	return out
}
