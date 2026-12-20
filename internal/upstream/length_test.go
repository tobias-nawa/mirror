// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package upstream

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// cutHandler answers with the status line, header, and the head of a body, and then closes the TCP connection
// without TLS close_notify, at a record boundary.
func cutHandler(t *testing.T, statusLine, header, head string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = fmt.Fprintf(rw, "%s\r\n%sConnection: close\r\n\r\n%s", statusLine, header, head)
		if err := rw.Flush(); err != nil {
			t.Error(err)
		}
		// Closing the TCP connection under the TLS one sends no close_notify.
		_ = conn.(*tls.Conn).NetConn().Close()
	}
}

// TestUnknownLength refuses a success whose end is only the close of the connection: a cut at a record boundary
// reads as a clean end (issue #204). An answer with a length or with chunked coding reports the cut. HTTP/1.0 has no
// chunked coding, so net/http ignores the header there (https://www.rfc-editor.org/rfc/rfc9112#section-6.1).
func TestUnknownLength(t *testing.T) {
	const head = "the head of a longer body"
	chunk := fmt.Sprintf("%x\r\n%s\r\n", len(head), head) // one whole chunk and no last chunk
	const chunked = "Transfer-Encoding: chunked\r\n"
	cases := []struct {
		name, statusLine, header, head, method string
		refused, cut                           bool
	}{
		{"200 without a length", "HTTP/1.1 200 OK", "", head, http.MethodGet, true, false},
		{"206 without a length", "HTTP/1.1 206 Partial Content", "", head, http.MethodGet, true, false},
		{"HTTP/1.0 200 chunked", "HTTP/1.0 200 OK", chunked, chunk, http.MethodGet, true, false},
		{"200 with a length", "HTTP/1.1 200 OK", "Content-Length: 1000\r\n", head, http.MethodGet, false, true},
		{"200 chunked", "HTTP/1.1 200 OK", chunked, chunk, http.MethodGet, false, true},
		{"204 without a length", "HTTP/1.1 204 No Content", "", "", http.MethodGet, false, false},
		{"404 without a length", "HTTP/1.1 404 Not Found", "", head, http.MethodGet, false, false},
		{"HEAD without a length", "HTTP/1.1 200 OK", "", "", http.MethodHead, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(cutHandler(t, tc.statusLine, tc.header, tc.head))
			defer srv.Close()
			c := mustClient(t, testOptions(targetFor(t, srv, "127.0.0.1")), hooks{classify: loopbackAs(classPrivate)})
			req, err := http.NewRequestWithContext(context.Background(), tc.method, srv.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := c.Do(req)
			if tc.refused {
				if !isRefused(err) || !errors.Is(err, ErrUnknownLength) {
					t.Fatalf("Do = %v, want a refusal for the unknown length", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Do = %v", err)
			}
			defer resp.Body.Close()
			if _, err = io.ReadAll(resp.Body); tc.cut != (err != nil) {
				t.Errorf("reading the body = %v, want an error: %v", err, tc.cut)
			}
		})
	}
}
