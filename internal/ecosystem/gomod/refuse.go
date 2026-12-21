// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package gomod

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

// The go command prints the body of any answer that is not 200 when its content type is text/plain with the
// charset utf-8, us-ascii, or none. It shows at most 8 lines and 648 bytes (maxErrorDetailLines and
// maxErrorDetailBytes), joins the lines with a newline and a tab, stops at the first blank line, drops a line
// that would pass the byte limit, and shows nothing when a character is neither printable nor a space
// (cmd/go/internal/web/http.go and api.go, Go 1.27.5). 8 lines of 76 bytes and 7 joins of 2 bytes are 622 bytes.
const (
	contentType  = "text/plain; charset=utf-8"
	maxBodyLines = 8
	maxLineBytes = 76
)

// statusOf maps a code of docs/concepts/04-policy-model.md to a status. Only not-found gets 404: the go command
// moves to the next GOPROXY entry after 404 or 410 (https://go.dev/ref/mod#goproxy-protocol), and a block must
// not send it to a source that mirror does not check. An unknown code is a bug in mirror, not a block.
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

// Refuse returns the answer for a block or an error: a status the go command does not read as "try the next
// proxy", unless the code is not-found, and a text body that it prints below the status.
func (a *Adapter) Refuse(req ecosystem.Request, code, message string) ecosystem.Reply {
	return ecosystem.Reply{
		Status:      statusOf(code),
		ContentType: contentType,
		Body:        errorBody(code, message),
	}
}

// errorBody is "<code>: <message>", reduced to printable ASCII and wrapped so that the go command shows all of
// it. Text past 8 lines is cut.
func errorBody(code, message string) []byte {
	var lines []string
	for _, para := range strings.Split(printable(code+": "+message), "\n") {
		lines = append(lines, wrap(para)...)
	}
	if len(lines) > maxBodyLines {
		lines = lines[:maxBodyLines]
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}

// printable keeps printable ASCII and line feeds, turns tabs and carriage returns into spaces, and replaces every
// other byte with "?". Upstream text never reaches a message, but a message carries names, and a control
// character would make the go command drop the whole body.
func printable(s string) string {
	b := []byte(s)
	for i, c := range b {
		switch {
		case c == '\n' || ' ' <= c && c <= '~':
		case c == '\t' || c == '\r':
			b[i] = ' '
		default:
			b[i] = '?'
		}
	}
	return string(b)
}

// wrap breaks one paragraph into lines of at most maxLineBytes at spaces, and breaks a longer word. A blank
// paragraph gives no line, because the go command stops at a blank line.
func wrap(para string) []string {
	var lines []string
	line := ""
	for _, word := range strings.Fields(para) {
		for len(word) > maxLineBytes {
			if line != "" {
				lines = append(lines, line)
				line = ""
			}
			lines = append(lines, word[:maxLineBytes])
			word = word[maxLineBytes:]
		}
		switch {
		case line == "":
			line = word
		case len(line)+1+len(word) <= maxLineBytes:
			line += " " + word
		default:
			lines = append(lines, line)
			line = word
		}
	}
	if line != "" {
		lines = append(lines, line)
	}
	return lines
}
