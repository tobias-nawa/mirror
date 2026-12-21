// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package ecosystem

import "io"

// Pull is a package request as the client sent it to the repository port. Nothing in it is checked except the
// mirror name syntax and the method.
type Pull struct {
	// Adapter is the adapter of the package type in the first path segment.
	Adapter Adapter
	// Mirror is the second path segment. It matches the syntax of a mirror name; whether the mirror exists is
	// for the core to check.
	Mirror string
	// Method is GET or HEAD.
	Method string
	// Path is the decoded URL path after /<type>/<mirror>/, unparsed: the core hands it to Adapter.Parse.
	Path string
	// RawQuery is the query of the URL without the "?", undecoded and unparsed. The core decides what to do with
	// it; the adapter interface has no argument for it yet, so no adapter sees it.
	RawQuery string
	// Accept is the Accept header, with several header lines joined by ", " (RFC 9110, section 5.3).
	Accept string
	// Token is the credential from the Authorization header, unchecked. It is empty when the client sent none.
	Token Token
	// Ping asks only whether Token may pull at all, as the OCI route /v2/ does before a client sends its first
	// request (docs/concepts/14-oci-images.md, "Routes"). Mirror and Path are empty. The core answers OutcomeServe
	// with an empty body for a valid pull token, and OutcomeUnauthenticated otherwise.
	Ping bool
}

// Outcome says how the repository port writes an Answer.
type Outcome int

// The outcomes of a request. The zero value is not an outcome, so an Answer the core did not fill is answered
// with 500.
const (
	// OutcomeServe sends Body.
	OutcomeServe Outcome = iota + 1
	// OutcomeRefuse sends the reply of Adapter.Refuse for Code and Message.
	OutcomeRefuse
	// OutcomeUnauthenticated sends 401: the request has no token, or a token that is not valid.
	OutcomeUnauthenticated
	// OutcomeDenied sends 403: the token may not pull from this mirror.
	OutcomeDenied
)

// Answer is the answer of the core to one Pull.
type Answer struct {
	Outcome Outcome

	// Body is the stream for OutcomeServe. The repository port closes it. It may be nil for a HEAD request.
	Body io.ReadCloser
	// ContentType of Body, as the adapter names it. Empty means application/octet-stream.
	ContentType string
	// Length is the size of Body in bytes, or -1 when the core does not know it. A body of another size ends the
	// connection, so that a client never takes a cut file for a whole one.
	Length int64
	// Digest is the sha256 of Body in the form "sha256:<64 hex digits>", for a file that the core checked. The OCI
	// routes send it as Docker-Content-Digest (OCI distribution specification); the other routes leave it out.
	Digest string
	// Next is the query of the next page, from Metadata.Next. The OCI routes send it in a Link header that points
	// to the path of the request (OCI distribution specification, "Listing Tags"); the other routes leave it out.
	Next string

	// Parsed is the request that Adapter.Parse returned, for OutcomeRefuse; the zero value when the core did not
	// parse the path.
	Parsed Request
	// Code is a reason code or an error code of docs/concepts/04-policy-model.md, for OutcomeRefuse.
	Code string
	// Message is the text for the user, for OutcomeRefuse. It holds no secret and no text of an upstream.
	Message string
}
