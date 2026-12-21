// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package repoapi

import (
	"net/http"
	"strings"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// ociType is the type of the adapter that serves the OCI routes. Its mirrors are reached below /v2/, never below
// /oci/ (decision 0079).
const ociType = "oci"

// OCIRoutes names the mirror of a path below /v2/ (decision 0079). cmd/mirror implements it on the settings in
// force, so a reload changes it.
type OCIRoutes interface {
	// IsOCIMirror reports whether name is an OCI mirror in force.
	IsOCIMirror(name string) bool
	// DefaultOCIMirror returns types.oci.default_mirror in force, or "" when it is not set.
	DefaultOCIMirror() string
}

// Texts of the OCI answers that repoapi writes itself.
const (
	msgOCIName = "the path names no OCI mirror: use /v2/<mirror>/<repository>/..., or ask the operator to set " +
		"types.oci.default_mirror"
	// The body of 401 follows the error format of the OCI distribution specification, section "Error Codes".
	ociUnauthorized = `{"errors":[{"code":"UNAUTHORIZED","message":"send a valid pull token as the password of ` +
		`Basic authentication"}]}` + "\n"
)

// isOCIPath reports whether the escaped path is the OCI base /v2/ or below it.
func isOCIPath(p string) bool { return p == "/v2" || strings.HasPrefix(p, "/v2/") }

// serveOCI answers a request below /v2/: the ping /v2/, which only checks the token, and /v2/<mirror>/<path>,
// which the core answers with the OCI adapter. The escaped path is the input: a repository name, a tag, and a
// digest have no "%" in the grammar of the specification, so a path with one is no OCI path.
func (h *handler) serveOCI(w http.ResponseWriter, r *http.Request, escaped string) {
	// Clients check this header on /v2/ to see that the host speaks the distribution API (OCI distribution
	// specification, end-1).
	w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeText(w, r, http.StatusMethodNotAllowed, msgMethod)
		return
	}
	token, ok := tokenFrom(r.Header)
	if !ok {
		writeOCIUnauthenticated(w, r)
		return
	}
	rest := strings.TrimPrefix(strings.TrimPrefix(escaped, "/v2"), "/")
	if rest == "" {
		h.ping(w, r, token)
		return
	}
	mirror, path, ok := h.ociRoute(rest)
	if !ok || strings.Contains(rest, "%") {
		// Only a caller with a valid token learns that a path names no mirror, so the answer lists no mirror
		// names to anyone else.
		if !h.authorized(w, r, token) {
			return
		}
		const code = ecosystem.CodeNotFound
		writeReply(w, r, h.oci.Refuse(ecosystem.Request{}, code, msgOCIName), code)
		return
	}
	req := Request{Adapter: h.oci, Mirror: mirror, Method: r.Method, Path: path, RawQuery: r.URL.RawQuery,
		Accept: joinValues(r.Header.Values("Accept")), Token: token}
	ans := h.core.Serve(r.Context(), req)
	switch {
	case ans.Outcome == OutcomeUnauthenticated:
		closeBody(ans)
		writeOCIUnauthenticated(w, r)
		return
	case ans.Outcome == OutcomeServe && validDigest(ans.Digest):
		w.Header().Set("Docker-Content-Digest", ans.Digest)
	case ans.Outcome == OutcomeServe && validNext(ans.Next):
		// The next page is on the path the client asked, so a client follows it through the same mirror.
		w.Header().Set("Link", "<"+escaped+"?"+ans.Next+`>; rel="next"`)
	}
	h.write(w, r, req, ans)
}

// ociRoute returns the mirror and the path below it of rest, the path after /v2/. A first segment that names an
// OCI mirror is that mirror; it wins over a repository of the same first segment. Any other path goes to the
// default mirror with the whole path as the repository, when one is set. Without routes, the first segment is the
// mirror, and the core checks that it exists.
func (h *handler) ociRoute(rest string) (mirror, path string, ok bool) {
	first, after, found := strings.Cut(rest, "/")
	if found && after != "" && validMirrorName(first) && (h.routes == nil || h.routes.IsOCIMirror(first)) {
		return first, after, true
	}
	if h.routes == nil {
		return "", "", false
	}
	if def := h.routes.DefaultOCIMirror(); validMirrorName(def) {
		return def, rest, true
	}
	return "", "", false
}

// ping answers /v2/: 200 with an empty JSON object for a pull token that works, and 401 with only a Basic challenge
// otherwise, since the pull token is the password and no token server exists (decision 0079).
func (h *handler) ping(w http.ResponseWriter, r *http.Request, token Token) {
	if h.authorized(w, r, token) {
		writeBody(w, r, http.StatusOK, "application/json", []byte("{}\n"))
	}
}

// authorized asks the core whether token may pull at all. When it may not, it writes the answer: 401 with the
// Basic challenge, or the refusal of the core, such as auth-unavailable.
func (h *handler) authorized(w http.ResponseWriter, r *http.Request, token Token) bool {
	req := Request{Adapter: h.oci, Method: r.Method, Token: token, Ping: true}
	ans := h.core.Serve(r.Context(), req)
	switch ans.Outcome {
	case OutcomeServe:
		closeBody(ans)
		return true
	case OutcomeUnauthenticated:
		closeBody(ans)
		writeOCIUnauthenticated(w, r)
	default:
		h.write(w, r, req, ans)
	}
	return false
}

// writeOCIUnauthenticated sends 401 with the one challenge an OCI client of mirror answers: Basic. A Bearer
// challenge would send the client to a token server that does not exist (decision 0079).
func writeOCIUnauthenticated(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("WWW-Authenticate", `Basic realm="mirror"`)
	writeBody(w, r, http.StatusUnauthorized, "application/json", []byte(ociUnauthorized))
}

// validNext reports whether next is a query of the next page that goes into a Link header as it is: not empty, and
// only letters, digits, and the characters "._-=&%", which a URL or a header carries unchanged; "%" starts an
// escape that the adapter wrote.
func validNext(next string) bool {
	const safe = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-=&%"
	return next != "" && strings.Trim(next, safe) == ""
}

// validDigest reports whether d is "sha256:" and 64 lower-case hex digits, the only digest mirror checks.
func validDigest(d string) bool {
	hex, ok := strings.CutPrefix(d, "sha256:")
	if !ok || len(hex) != 64 {
		return false
	}
	return strings.Trim(hex, "0123456789abcdef") == ""
}

func closeBody(ans Answer) {
	if ans.Body != nil {
		_ = ans.Body.Close()
	}
}
