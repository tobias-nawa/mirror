// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"bytes"
	"errors"
	"io"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/policy"
	"github.com/tobias-nawa/mirror/internal/upstream"
)

// Codes of the errors that are not decisions and that only the core finds (docs/concepts/04-policy-model.md,
// "Errors that are not decisions").
const (
	codeDownloadMismatch  = "download-mismatch"
	codeDownloadInvalid   = "download-invalid"
	codeBlobDamaged       = "blob-damaged"
	codeStorageFull       = "storage-full"
	codeAuditUnavailable  = "audit-unavailable"
	codeAuthUnavailable   = "auth-unavailable"
	codeFileHostRefused   = "file-host-refused"
	codeQuarantined       = "quarantined"
	codePolicyUnavailable = string(policy.CodePolicyUnavailable)
	codeHashMismatch      = string(policy.CodeHashMismatch)
	codeHashMissing       = string(policy.CodeHashMissing)
)

// Messages of errors that are not decisions. They name no host and no upstream text.
const (
	msgAuditUnavailable = "mirror cannot write the audit log entry for this request, so it sends nothing; retry " +
		"later, or tell the operator"
	msgStorage = "mirror cannot store the file; retry later, or tell the operator"
	// msgManifestType names no value of the manifest, which is upstream data.
	msgManifestType = "the manifest names no media type that mirror serves"
)

func refuse(req ecosystem.Request, code, msg string) ecosystem.Answer {
	return ecosystem.Answer{Outcome: ecosystem.OutcomeRefuse, Parsed: req, Code: code, Message: msg}
}

// refuseError answers an error of an adapter or of the fetch. An *ecosystem.Error carries its code and a message
// that is safe to show. Any other error gets fallback, or upstream-unavailable when it is a failure of the
// upstream, with a message that names nothing of the cause.
func refuseError(req ecosystem.Request, err error, fallback string) ecosystem.Answer {
	var ee *ecosystem.Error
	var tooLarge *upstream.TooLargeError
	switch {
	case errors.As(err, &tooLarge):
		return refuse(req, ecosystem.CodeSizeLimit, "the upstream answer is larger than the size limit")
	case errors.As(err, &ee) && ee.Code != "":
		return refuse(req, ee.Code, ee.Msg)
	case errors.Is(err, ecosystem.ErrNotFound):
		return refuse(req, ecosystem.CodeNotFound, "the upstream does not have this package, version, or file")
	case fallback == ecosystem.CodeNotFound:
		return refuse(req, fallback, "the path is not one this package type knows")
	}
	return refuse(req, ecosystem.CodeUpstreamUnavailable, "the upstream cannot be reached or did not answer in "+
		"time; retry later")
}

// serveBytes answers with a document the core built.
func serveBytes(body []byte, req ecosystem.Request) ecosystem.Answer {
	return ecosystem.Answer{Outcome: ecosystem.OutcomeServe, Body: io.NopCloser(bytes.NewReader(body)),
		ContentType: contentType(req), Length: int64(len(body))}
}

// contentType is the media type the adapter names in Form (ecosystem.Request). Empty gives the default of the
// repository port.
func contentType(req ecosystem.Request) string { return req.Form }
