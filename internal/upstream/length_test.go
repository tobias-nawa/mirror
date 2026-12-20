// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package upstream

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// cutHandler answers with status, header, and the head of a body, and then closes the TCP connection without TLS
// close_notify, at a record boundary.
func cutHandler(t *testing.T, status int, header, head string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = fmt.Fprintf(rw, "HTTP/1.1 %d %s\r\n%sConnection: close\r\n\r\n%s", status, http.StatusText(status),
			header, head)
		if err := rw.Flush(); err != nil {
			t.Error(err)
		}
		// Closing the TCP connection under the TLS one sends no close_notify.
		_ = conn.(*tls.Conn).NetConn().Close()
	}
}

// TestUnknownLength refuses a success whose end is only the close of the connection: a cut at a record boundary
// reads as a clean end (issue #204). An answer with a length or with chunked coding reports the cut.
func TestUnknownLength(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		header  string
		method  string
		refused bool
	}{
		{"200 without a length", http.StatusOK, "", http.MethodGet, true},
		{"206 without a length", http.StatusPartialContent, "", http.MethodGet, true},
		{"200 with a length", http.StatusOK, "Content-Length: 1000\r\n", http.MethodGet, false},
		{"200 chunked", http.StatusOK, "Transfer-Encoding: chunked\r\n", http.MethodGet, false},
		{"404 without a length", http.StatusNotFound, "", http.MethodGet, false},
		{"HEAD without a length", http.StatusOK, "", http.MethodHead, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			head := "the head of a longer body"
			if strings.HasPrefix(tc.header, "Transfer-Encoding") {
				// One whole chunk and no last chunk.
				head = fmt.Sprintf("%x\r\n%s\r\n", len(head), head)
			}
			srv := httptest.NewTLSServer(cutHandler(t, tc.status, tc.header, head))
			defer srv.Close()
			c := mustClient(t, testOptions(targetFor(t, srv, "127.0.0.1")), hooks{classify: loopbackAs(classPrivate)})
			req, err := http.NewRequestWithContext(context.Background(), tc.method, srv.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := c.Do(req)
			if tc.refused {
				if !isRefused(err) {
					t.Fatalf("Do = %v, want a refusal", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Do = %v", err)
			}
			defer resp.Body.Close()
			_, err = io.ReadAll(resp.Body)
			if tc.status == http.StatusOK && tc.method == http.MethodGet && err == nil {
				t.Error("a cut body with a length or chunked coding reads as complete")
			}
		})
	}
}
