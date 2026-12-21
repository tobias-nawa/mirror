// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package nuget

import (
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

// warningHeader is the response header whose value the client prints as a warning, for every response it gets
// (ServerWarningLogHandler.cs and ProtocolConstants.ServerWarningHeader in NuGet.Protocol). The client ignores the
// body of an error answer: it reports only "Response status code does not indicate success: 403 (Forbidden)."
const warningHeader = "X-NuGet-Warning"

// maxMessageBytes bounds the text of a refusal. The client prints it on one line. Starting value.
const maxMessageBytes = 1024

// statusOf maps a code of docs/concepts/04-policy-model.md to a status. Only not-found gets 404: the client reads
// 404 on a version list as "this source does not have the package" and goes on with its other sources, and a
// block must not send it to a source that mirror does not check. Every other error status fails the restore. The
// client retries a status of 500 or more (HttpRetryHandler.cs in NuGet.Protocol), so 502 and 503 are for failures
// that can pass. An unknown code is a bug in mirror, not a block.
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

// Refuse returns the answer for a block or an error. The client prints the text from the X-NuGet-Warning header
// as "warn : mirror: <code>: <message>" before it fails, and a person with curl reads the same line in the body.
func (a *Adapter) Refuse(req ecosystem.Request, code, message string) ecosystem.Reply {
	text := oneLine("mirror: " + code + ": " + message)
	return ecosystem.Reply{
		Status:       statusOf(code),
		ContentType:  "text/plain; charset=utf-8",
		Body:         []byte(text + "\n"),
		NoticeHeader: warningHeader,
		Notice:       text,
	}
}

// oneLine keeps printable ASCII, turns every run of white space and other bytes into one space, and cuts the text
// to maxMessageBytes. The client prints the header to the terminal as it is, so a control character would reach
// the terminal.
func oneLine(s string) string {
	b := make([]byte, 0, min(len(s), maxMessageBytes))
	space := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= ' ' || c > '~' {
			space = true
			continue
		}
		need := 1
		if space && len(b) > 0 {
			need = 2
		}
		if len(b)+need > maxMessageBytes {
			break
		}
		if need == 2 {
			b = append(b, ' ')
		}
		space = false
		b = append(b, c)
	}
	return string(b)
}
