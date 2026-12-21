// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package rpm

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

// statusOf maps a code of docs/concepts/04-policy-model.md to a status. Only not-found gets 404. dnf tries the next
// base URL of a repository after any failed download and reports the status when none is left; a block gets 403.
// An unknown code is a bug in mirror, not a block.
func statusOf(code string) int {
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

// Refuse returns the answer for a block or an error: plain text, "<code>: <message>". The text keeps printable
// ASCII and line feeds only, because a client may write the body to a terminal.
func (a *Adapter) Refuse(req ecosystem.Request, code, message string) ecosystem.Reply {
	body := printable(code+": "+message, maxMessageBytes) + "\n"
	return ecosystem.Reply{Status: statusOf(code), ContentType: MediaText, Body: []byte(body)}
}

// printable keeps printable ASCII and line feeds, turns every other byte into a space, and cuts the text to at most
// limit bytes.
func printable(s string, limit int) string {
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
