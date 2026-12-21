// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package npm

import (
	"encoding/json"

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

// maxMessageBytes bounds the text in an error body. npm prints it on one line after the status and the URL.
// Starting value.
const maxMessageBytes = 1024

// statusOf maps a code of docs/concepts/04-policy-model.md to a status. Only not-found gets 404, the status npm
// reports as "could not be found" (npm 11.16.0, lib/utils/error-message.js); a block gets 403, which npm reports
// with the text "forbidden by your security policy". npm retries a 5xx answer (make-fetch-happen), so 502 and 503
// are for failures that can pass. An unknown code is a bug in mirror, not a block.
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

// errorBody is the JSON body that npm reads on an error answer.
type errorBody struct {
	Error string `json:"error"`
}

// Refuse returns the answer for a block or an error. npm parses the body of every answer of 400 or more as JSON
// and appends its "error" member to the message "<status> <reason> - GET <url>" (npm-registry-fetch 19.1.1,
// lib/check-response.js and lib/errors.js). A body that is not JSON, or has no "error", adds nothing.
func (a *Adapter) Refuse(req ecosystem.Request, code, message string) ecosystem.Reply {
	body, _ := json.Marshal(errorBody{Error: oneLine(code + ": " + message)}) // a struct of strings always marshals
	return ecosystem.Reply{Status: statusOf(code), ContentType: mediaFull, Body: append(body, '\n')}
}

// oneLine keeps printable ASCII, turns every run of white space and other bytes into one space, and cuts the text
// to maxMessageBytes. npm prints the message to the terminal as it is, so a control character would reach the
// terminal.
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
