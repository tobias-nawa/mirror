// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package maven

import (
	"encoding/json"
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

// problemType is the media type of an RFC 9457 problem details object. maven-resolver compares the Content-Type with
// this string exactly, so the answer carries no parameter (RFC9457Reporter in maven-resolver 1.9.24, which Maven
// 3.9.11 uses).
const problemType = "application/problem+json"

// maxDetailLen bounds the message in an error answer. Starting value.
const maxDetailLen = 2048

// statusOf maps a code of docs/concepts/04-policy-model.md to a status. Only not-found gets 404: maven-resolver reads
// 404 and 410 as "not found" (HttpTransporter.classify), caches that in the local repository, and goes on with the
// next repository that may have the file. A block must not send it to a source that mirror does not check. An
// unknown code is a bug in mirror, not a block.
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

// problem is an RFC 9457 problem details object. maven-resolver 1.9.24 and later reads type, status, title, detail,
// and instance, and Maven prints them in the message of the failed transfer:
// "RFC9457Payload {type=about:blank, status=403, title='cooldown-active, detail='blocked ...". The title is the
// code, so the reason stands at the start of what Maven prints.
type problem struct {
	Status int    `json:"status"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
}

// Refuse returns the answer for a block or an error: a problem details object. An older Maven prints only the
// status line of it. The code and the message keep printable ASCII and line feeds only, so no control character
// reaches the terminal of the user.
func (a *Adapter) Refuse(req ecosystem.Request, code, message string) ecosystem.Reply {
	status := statusOf(code)
	// json.Marshal fails only on values such as channels and functions, which problem does not hold.
	body, _ := json.Marshal(problem{
		Status: status,
		Title:  printable(code, maxDetailLen),
		Detail: printable(message, maxDetailLen),
	})
	return ecosystem.Reply{Status: status, ContentType: problemType, Body: body}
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
