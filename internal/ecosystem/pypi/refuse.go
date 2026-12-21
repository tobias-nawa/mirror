// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package pypi

import (
	"encoding/json"
	"strings"
	"unicode/utf8"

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

// problemType is the media type of an error answer of the simple API (PEP 847: an RFC 9457 problem details object,
// https://packaging.python.org/en/latest/specifications/simple-repository-api/, "Error Responses").
const problemType = "application/problem+json"

// maxDetailLen bounds the message in an error answer. Starting value.
const maxDetailLen = 2048

// statusOf maps a code of docs/concepts/04-policy-model.md to a status. Only not-found gets 404: pip and uv read
// 404 on a project page as "this index does not have the project" and go on with the next index they know, and a
// block must not send them to a source that mirror does not check. An unknown code is a bug in mirror, not a block.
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

// problem is an RFC 9457 problem details object. It has no title: uv 0.13.7 prints "Server message: <title>,
// <detail>", and the message already names the reason code. The code is an extension member, for scripts.
type problem struct {
	Status int    `json:"status"`
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// Refuse returns the answer for a block or an error: a problem details object, which a client that implements
// PEP 847 shows to the user. The message keeps its line feeds and printable characters only.
func (a *Adapter) Refuse(req ecosystem.Request, code, message string) ecosystem.Reply {
	status := statusOf(code)
	lines := strings.Split(message, "\n")
	for i, l := range lines {
		lines[i] = printable(l, maxDetailLen)
	}
	// json.Marshal fails only on values such as channels and functions, which problem does not hold.
	body, _ := json.Marshal(problem{
		Status: status,
		Code:   printable(code, maxDetailLen),
		Detail: cut(strings.Join(lines, "\n"), maxDetailLen),
	})
	return ecosystem.Reply{Status: status, ContentType: problemType, Body: body}
}

// cut shortens s to at most limit bytes without splitting a character.
func cut(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit]
}
