// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"net/http"
)

// The problem codes of the user API and the admin API (docs/concepts/08-api.md, "Errors"; docs/use/api-problems.md).
// Each code is the anchor of one heading on the page of the problems, and the type URI ends in it.
const (
	ProblemInvalidRequest         = "invalid-request"
	ProblemSecretReference        = "secret-reference-refused"
	ProblemUnauthenticated        = "unauthenticated"
	ProblemForbidden              = "forbidden"
	ProblemSessionOnAPI           = "session-on-api"
	ProblemOwnRequest             = "own-request"
	ProblemCrossOrigin            = "cross-origin"
	ProblemNotFound               = "not-found"
	ProblemMethodNotAllowed       = "method-not-allowed"
	ProblemAlreadyExists          = "already-exists"
	ProblemWrongState             = "wrong-state"
	ProblemSetInFile              = "set-in-file"
	ProblemSettingsIgnored        = "settings-ignored"
	ProblemStartSetting           = "start-setting"
	ProblemNotExemptable          = "not-exemptable"
	ProblemVersionNotSeen         = "version-not-seen"
	ProblemReleaseNotAllowed      = "release-not-allowed"
	ProblemPinned                 = "pinned"
	ProblemJobRunning             = "job-running"
	ProblemTooManyEntries         = "too-many-entries"
	ProblemPreconditionFailed     = "precondition-failed"
	ProblemRequestTooLarge        = "request-too-large"
	ProblemUnsupportedMediaType   = "unsupported-media-type"
	ProblemPreconditionRequired   = "precondition-required"
	ProblemRateLimited            = "rate-limited"
	ProblemInternal               = "internal"
	ProblemUpstreamCheckFailed    = "upstream-check-failed"
	ProblemUpstreamUnavailable    = "upstream-unavailable"
	ProblemSetupMode              = "setup-mode"
	ProblemNoQuorum               = "no-quorum"
	ProblemAuditUnavailable       = "audit-unavailable"
	ProblemAuthUnavailable        = "auth-unavailable"
	ProblemNodeUnreachable        = "node-unreachable"
	ProblemUnavailable            = "unavailable"
	problemTypeBase               = "https://github.com/tobias-nawa/mirror/blob/main/docs/use/api-problems.md#"
	maxFieldErrors                = 100
	problemTitleForUnknownProblem = "Internal error"
)

// problemInfo is the status and the fixed English title of a code. The title never changes between occurrences of
// a code (RFC 9457, section 3.1.3) and is not translated (docs/concepts/08-api.md, "Errors").
type problemInfo struct {
	status int
	title  string
}

// problems holds every code of the table "Errors" of docs/concepts/08-api.md, in its order.
var problems = []struct {
	code string
	problemInfo
}{
	{ProblemInvalidRequest, problemInfo{http.StatusBadRequest, "Invalid request"}},
	{ProblemSecretReference, problemInfo{http.StatusBadRequest, "Secret reference refused"}},
	{ProblemUnauthenticated, problemInfo{http.StatusUnauthorized, "Not authenticated"}},
	{ProblemForbidden, problemInfo{http.StatusForbidden, "Forbidden"}},
	{ProblemSessionOnAPI, problemInfo{http.StatusForbidden, "Session cookie on the API"}},
	{ProblemOwnRequest, problemInfo{http.StatusForbidden, "Own request"}},
	{ProblemCrossOrigin, problemInfo{http.StatusForbidden, "Cross-origin request"}},
	{ProblemNotFound, problemInfo{http.StatusNotFound, "Not found"}},
	{ProblemMethodNotAllowed, problemInfo{http.StatusMethodNotAllowed, "Method not allowed"}},
	{ProblemAlreadyExists, problemInfo{http.StatusConflict, "Already exists"}},
	{ProblemWrongState, problemInfo{http.StatusConflict, "Wrong state"}},
	{ProblemSetInFile, problemInfo{http.StatusConflict, "Set in the config file"}},
	{ProblemSettingsIgnored, problemInfo{http.StatusConflict, "Settings ignored"}},
	{ProblemStartSetting, problemInfo{http.StatusConflict, "Start setting"}},
	{ProblemNotExemptable, problemInfo{http.StatusConflict, "Not exemptable"}},
	{ProblemVersionNotSeen, problemInfo{http.StatusConflict, "Version not seen"}},
	{ProblemReleaseNotAllowed, problemInfo{http.StatusConflict, "Release not allowed"}},
	{ProblemPinned, problemInfo{http.StatusConflict, "Pinned"}},
	{ProblemJobRunning, problemInfo{http.StatusConflict, "Job running"}},
	{ProblemTooManyEntries, problemInfo{http.StatusConflict, "Too many entries"}},
	{ProblemPreconditionFailed, problemInfo{http.StatusPreconditionFailed, "Precondition failed"}},
	{ProblemRequestTooLarge, problemInfo{http.StatusRequestEntityTooLarge, "Request too large"}},
	{ProblemUnsupportedMediaType, problemInfo{http.StatusUnsupportedMediaType, "Unsupported media type"}},
	{ProblemPreconditionRequired, problemInfo{http.StatusPreconditionRequired, "Precondition required"}},
	{ProblemRateLimited, problemInfo{http.StatusTooManyRequests, "Rate limited"}},
	{ProblemInternal, problemInfo{http.StatusInternalServerError, problemTitleForUnknownProblem}},
	{ProblemUpstreamCheckFailed, problemInfo{http.StatusBadGateway, "Upstream check failed"}},
	{ProblemUpstreamUnavailable, problemInfo{http.StatusBadGateway, "Upstream unavailable"}},
	{ProblemSetupMode, problemInfo{http.StatusServiceUnavailable, "Setup mode"}},
	{ProblemNoQuorum, problemInfo{http.StatusServiceUnavailable, "No quorum"}},
	{ProblemAuditUnavailable, problemInfo{http.StatusServiceUnavailable, "Audit log unavailable"}},
	{ProblemAuthUnavailable, problemInfo{http.StatusServiceUnavailable, "Credentials cannot be checked"}},
	{ProblemNodeUnreachable, problemInfo{http.StatusServiceUnavailable, "Node unreachable"}},
	{ProblemUnavailable, problemInfo{http.StatusServiceUnavailable, "Unavailable"}},
}

func lookupProblem(code string) (problemInfo, bool) {
	for _, p := range problems {
		if p.code == code {
			return p.problemInfo, true
		}
	}
	return problemInfo{}, false
}

// ProblemCodes returns every problem code, in the order of the table of docs/concepts/08-api.md.
func ProblemCodes() []string {
	out := make([]string, 0, len(problems))
	for _, p := range problems {
		out = append(out, p.code)
	}
	return out
}

// FieldError names one field or query parameter of an invalid request: a JSON pointer (RFC 6901) into the body,
// or the name of the parameter.
type FieldError struct {
	Pointer string
	Message string
}

// Problem is the error of an API operation: a code of docs/use/api-problems.md and a detail that says what
// happened, why, and what to do. A detail never holds a secret, a token, a host path, or text of an upstream
// response.
type Problem struct {
	Code   string
	Detail string
	// Errors is only for invalid-request; at most 100 entries are kept.
	Errors []FieldError
	// Existing is only for already-exists and job-running: the path of the object or job that has the key.
	Existing string
	// RetryAfter is only for rate-limited: the seconds until a request can succeed, at least 1.
	RetryAfter int
}

// NewProblem returns a problem with code and detail.
func NewProblem(code, detail string) *Problem { return &Problem{Code: code, Detail: detail} }

// invalid returns an invalid-request problem that names the field or query parameter.
func invalid(field, msg string) *Problem {
	return &Problem{Code: ProblemInvalidRequest, Detail: field + ": " + msg,
		Errors: []FieldError{{Pointer: field, Message: msg}}}
}

func (p *Problem) Error() string { return p.Code + ": " + p.Detail }

// Status is the HTTP status of the code; an unknown code is a bug and gets 500.
func (p *Problem) Status() int {
	info, ok := lookupProblem(p.Code)
	if !ok {
		return http.StatusInternalServerError
	}
	return info.status
}

// Title is the fixed English title of the code.
func (p *Problem) Title() string {
	info, ok := lookupProblem(p.Code)
	if !ok {
		return problemTitleForUnknownProblem
	}
	return info.title
}

// Type is the type URI of the code (decision 0065). An unknown code is a bug and gets the type of internal.
func (p *Problem) Type() string {
	if _, ok := lookupProblem(p.Code); !ok {
		return problemTypeBase + ProblemInternal
	}
	return problemTypeBase + p.Code
}

// FieldErrors returns at most the first 100 field errors: the schema bounds the list (Problem.errors, maxItems).
func (p *Problem) FieldErrors() []FieldError {
	return p.Errors[:min(len(p.Errors), maxFieldErrors)]
}

// AsProblem returns the problem of err. A call past its time limit is unavailable. Any other error that is not a
// *Problem is a bug or a failure the operation did not name, and becomes internal with a detail that tells nothing
// about the cause; the caller logs the cause.
func AsProblem(err error) *Problem {
	var p *Problem
	switch {
	case errors.As(err, &p):
		if _, ok := lookupProblem(p.Code); ok {
			return p
		}
	case errors.Is(err, context.DeadlineExceeded):
		return NewProblem(ProblemUnavailable, "the call ran past its time limit of 30 seconds; ask for less, such "+
			"as a shorter time range or a smaller page")
	}
	return NewProblem(ProblemInternal, "mirror hit an internal error; the log of the node has the details")
}
