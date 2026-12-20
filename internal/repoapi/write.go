// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package repoapi

import (
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// Texts of the answers that repoapi writes itself. They name no input of the client.
const (
	msgNotFound   = "not found: the repository port serves package paths of the form /<type>/<mirror>/<path>\n"
	msgMethod     = "method not allowed: the repository port answers GET and HEAD only\n"
	msgMirrorName = "the path has no valid mirror name: a mirror name has 1 to 63 characters a-z, 0-9, and -, " +
		"not at the start or the end"
	msgUnauthenticated = "unauthenticated: send a valid pull token in the Authorization header, as a bearer " +
		"token or as the password of Basic authentication\n"
	msgDenied   = "forbidden: this pull token may not read this mirror; ask an admin for a token that may\n"
	msgInternal = "internal error: mirror cannot answer this request; retry, or tell the operator\n"
)

const (
	textPlain   = "text/plain; charset=utf-8"
	octetStream = "application/octet-stream"
)

// setCommon sets the headers of every answer of the port.
//
// Cache-Control: no-store keeps every cache, shared or private, from storing the answer (RFC 9111, section
// 5.2.2.5). A shared proxy must not hand a private package to another client, and a stored block or version list
// would outlive the policy change that lifts it; private (section 5.2.2.7) would still let a client cache keep it.
// nosniff makes a browser use the content type the adapter named (https://fetch.spec.whatwg.org/#x-content-type-
// options-header). The sandbox policy keeps a package file that is opened in a browser from running script under
// the origin of mirror (https://www.w3.org/TR/CSP3/#directive-sandbox).
func setCommon(h http.Header, contentType string) {
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	h.Set("Content-Type", contentType)
}

// write writes the answer of the core.
func (h *handler) write(w http.ResponseWriter, r *http.Request, req Request, ans Answer) {
	if ans.Body != nil {
		defer func() { _ = ans.Body.Close() }()
	}
	switch ans.Outcome {
	case OutcomeServe:
		writeStream(w, r, ans)
	case OutcomeRefuse:
		if ans.Code == "" {
			writeText(w, r, http.StatusInternalServerError, msgInternal)
			return
		}
		writeReply(w, r, req.Adapter.Refuse(ans.Parsed, ans.Code, ans.Message), ans.Code)
	case OutcomeUnauthenticated:
		writeUnauthenticated(w, r)
	case OutcomeDenied:
		writeText(w, r, http.StatusForbidden, msgDenied)
	default:
		writeText(w, r, http.StatusInternalServerError, msgInternal)
	}
}

// writeStream sends the body of the core. A read error or a body of another size than Length aborts the
// connection: with a chunked answer a plain return would end the body cleanly, and the client would keep a cut
// file.
func writeStream(w http.ResponseWriter, r *http.Request, ans Answer) {
	head := r.Method == http.MethodHead
	if ans.Body == nil && !head {
		writeText(w, r, http.StatusInternalServerError, msgInternal)
		return
	}
	ct := ans.ContentType
	if ct == "" {
		ct = octetStream
	}
	setCommon(w.Header(), ct)
	if ans.Length >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(ans.Length, 10))
	}
	w.WriteHeader(http.StatusOK)
	if head {
		return
	}
	n, err := io.Copy(w, ans.Body)
	if err != nil || ans.Length >= 0 && n != ans.Length {
		panic(http.ErrAbortHandler)
	}
}

// writeReply sends a reply of Adapter.Refuse. A reply that replyAllowed refuses, or that names a notice header
// outside noticeHeaders, is a bug in the adapter and becomes 500.
func writeReply(w http.ResponseWriter, r *http.Request, reply ecosystem.Reply, code string) {
	name := http.CanonicalHeaderKey(reply.NoticeHeader)
	if !replyAllowed(reply.Status, code) || reply.NoticeHeader != "" && !noticeHeaders[name] {
		writeText(w, r, http.StatusInternalServerError, msgInternal)
		return
	}
	ct := reply.ContentType
	if ct == "" {
		ct = octetStream
	}
	if reply.NoticeHeader != "" && noticeAllowed(reply.Notice) {
		w.Header().Set(name, reply.Notice)
	}
	writeBody(w, r, reply.Status, ct, reply.Body)
}

// noticeHeaders is every header an adapter may name for a notice, in canonical form. A fixed list keeps an adapter
// from setting a header that a proxy in front of mirror acts on, such as X-Accel-Redirect. NuGet logs
// X-NuGet-Warning as a warning (ProtocolConstants.ServerWarningHeader in NuGet.Client).
var noticeHeaders = map[string]bool{"X-Nuget-Warning": true}

// maxNotice bounds the value of a notice header. Starting value.
const maxNotice = 2048

// noticeAllowed reports whether a notice may be sent: one line of printable ASCII, so no value can end the header
// or reach a terminal as a control character. writeBody sets the headers of every answer after it, so a notice
// cannot replace one of them.
func noticeAllowed(value string) bool {
	return value != "" && len(value) <= maxNotice &&
		!strings.ContainsFunc(value, func(r rune) bool { return r < ' ' || r > '~' })
}

// replyAllowed reports whether a refusal may have status. It must be an error status (RFC 9110, section 15). It
// must not tell the client "not here, try another source" for any code but not-found: a block must never send a
// client on to a source that mirror does not check (docs/concepts/04-policy-model.md). And it must not be a status
// that needs a header the adapter cannot set: 401 needs WWW-Authenticate, 405 needs Allow, and 407 needs
// Proxy-Authenticate (RFC 9110, sections 15.5.2, 15.5.6, and 15.5.8).
func replyAllowed(status int, code string) bool {
	switch status {
	case http.StatusUnauthorized, http.StatusMethodNotAllowed, http.StatusProxyAuthRequired:
		return false
	case http.StatusNotFound, http.StatusGone:
		return code == ecosystem.CodeNotFound
	}
	return 400 <= status && status <= 599
}

// writeUnauthenticated sends 401 with the problem type unauthenticated and a Bearer and a Basic challenge, the two
// schemes the port reads (RFC 9110, section 11.6.1, requires a challenge; RFC 6750, section 3; RFC 7617, section
// 2). The answer is the same for a missing, unknown, wrong, expired, and revoked token, so it tells nobody which
// token exists (docs/concepts/05-roles-and-auth.md, "Fail closed").
func writeUnauthenticated(w http.ResponseWriter, r *http.Request) {
	w.Header().Add("WWW-Authenticate", `Bearer realm="mirror"`)
	w.Header().Add("WWW-Authenticate", `Basic realm="mirror"`)
	writeText(w, r, http.StatusUnauthorized, msgUnauthenticated)
}

func writeText(w http.ResponseWriter, r *http.Request, status int, msg string) {
	writeBody(w, r, status, textPlain, []byte(msg))
}

// writeBody sends a complete body, and for HEAD only its headers.
func writeBody(w http.ResponseWriter, r *http.Request, status int, contentType string, body []byte) {
	setCommon(w.Header(), contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(body)
}
