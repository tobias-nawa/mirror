// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oci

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

// The error codes of the specification ("Error Codes"), and UNAVAILABLE, which the reference registry sends with
// 503 and clients print like the others.
const (
	errManifestUnknown = "MANIFEST_UNKNOWN"
	errBlobUnknown     = "BLOB_UNKNOWN"
	errNameUnknown     = "NAME_UNKNOWN"
	errDenied          = "DENIED"
	errUnavailable     = "UNAVAILABLE"
	errUnknown         = "UNKNOWN"
)

// maxMessageBytes bounds the message of an error body. Starting value.
const maxMessageBytes = 1024

// mediaError is the Content-Type of an error body.
const mediaError = "application/json"

// blocks are the reason codes of a block: the client gets 403 and DENIED with the reason.
var blocks = []string{"private-namespace", "deny-list", "malware", "hash-missing", "hash-mismatch",
	"quarantined", "file-host-refused", "cooldown-active", "publish-time-missing", "install-script", "external-source"}

// statusOf maps a code of docs/concepts/04-policy-model.md to a status and an error code of the specification. A
// client retries a 5xx answer, so 502 and 503 are for failures that can pass. An unknown code is a bug in mirror.
func statusOf(req ecosystem.Request, code string) (int, string) {
	switch code {
	case ecosystem.CodeNotFound:
		return statusNotFound, unknownOf(req)
	case ecosystem.CodeUpstreamUnavailable, ecosystem.CodeSizeLimit, "download-mismatch", "download-invalid":
		return statusBadGateway, errUnavailable
	case "no-quorum", "policy-unavailable", "feed-unavailable", "audit-unavailable", "storage-full", "blob-damaged",
		"auth-unavailable":
		return statusUnavailable, errUnavailable
	}
	for _, b := range blocks {
		if code == b {
			return statusForbidden, errDenied
		}
	}
	return statusInternal, errUnknown
}

// unknownOf is the error code of a request whose content does not exist.
func unknownOf(req ecosystem.Request) string {
	switch {
	case req.Form == ecosystem.FormManifest:
		return errManifestUnknown
	case req.Kind == ecosystem.KindFile:
		return errBlobUnknown
	}
	return errNameUnknown
}

// Refuse returns the error body of the specification, {"errors": [{"code", "message"}]}, with the reason code of
// mirror at the start of the message. podman, skopeo, and docker print the message. It keeps printable ASCII only,
// so no control character reaches the terminal.
func (a *Adapter) Refuse(req ecosystem.Request, code, message string) ecosystem.Reply {
	status, ocicode := statusOf(req, code)
	// A string always marshals; ocicode is one of the constants above and needs no escaping.
	msg, _ := json.Marshal(printable(code+": "+message, maxMessageBytes))
	body := []byte(`{"errors":[{"code":"` + ocicode + `","message":` + string(msg) + `}]}`)
	return ecosystem.Reply{Status: status, ContentType: mediaError, Body: append(body, '\n')}
}

// printable turns every byte outside printable ASCII into a space, trims the text, and cuts it to at most limit
// bytes.
func printable(s string, limit int) string {
	b := []byte(s)
	for i, c := range b {
		if c < ' ' || c > '~' {
			b[i] = ' '
		}
	}
	out := strings.TrimSpace(string(b))
	if len(out) > limit {
		out = strings.TrimSpace(out[:limit])
	}
	return out
}
