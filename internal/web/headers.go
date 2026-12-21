// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package web

import "net/http"

// CSP is the Content-Security-Policy of every answer of a web UI. Scripts, styles, requests, and form targets come
// from the origin of the page only, and nothing else loads: no inline script or style, no eval, and no source with
// 'unsafe-', so a value that escaped into a page still cannot run (CSP Level 3, https://www.w3.org/TR/CSP3/).
// frame-ancestors keeps another site from framing a page, and base-uri keeps an injected <base> from moving the
// relative paths.
const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'self'; " +
	"frame-ancestors 'none'; base-uri 'none'"

// SetHeaders sets the security headers of a web UI answer:
//   - nosniff, so a browser takes the Content-Type as sent (https://fetch.spec.whatwg.org/#x-content-type-options-header);
//   - X-Frame-Options for browsers that do not read frame-ancestors;
//   - no Referer, so a path with a package name does not leave with a followed link;
//   - Cross-Origin-Opener-Policy and Cross-Origin-Resource-Policy, so a page of another origin gets no handle on a
//     window and cannot embed an answer.
//
// No Strict-Transport-Security: it binds every port of the host, a port in plain HTTP mode included.
func SetHeaders(h http.Header) {
	h.Set("Content-Security-Policy", CSP)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
}

// Secure sets the security headers on every answer of next, also on a redirect, a 404, and an answer of the core.
func Secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		SetHeaders(w.Header())
		next.ServeHTTP(w, r)
	})
}
