// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package repoapi

import (
	"io"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// TestOCINextPage: the next page of a tag list goes into a Link header on the path of the request, and a query
// that could break out of the header is left out.
func TestOCINextPage(t *testing.T) {
	for next, want := range map[string]string{
		"n=2&last=v1.0_rc-1":        `</v2/hub/library/alpine/tags/list?n=2&last=v1.0_rc-1>; rel="next"`,
		"artifactType=a%2Fb%2Bjson": `</v2/hub/library/alpine/tags/list?artifactType=a%2Fb%2Bjson>; rel="next"`,
		"":                          "",
		"n=2>; rel=x":               "",
		"n=2\r\nX: y":               "",
	} {
		core := &fakeCore{answer: func(Request) Answer {
			return Answer{Outcome: OutcomeServe, Body: io.NopCloser(strings.NewReader("{}")), Length: 2, Next: next}
		}}
		h := New(core, Options{Adapters: []ecosystem.Adapter{&fakeAdapter{typ: "oci"}}})
		w := do(h, "GET", "/v2/hub/library/alpine/tags/list?n=2", "Authorization", basicGood)
		if w.Code != 200 || w.Result().Header.Get("Link") != want {
			t.Errorf("next %q: %d %q", next, w.Code, w.Result().Header.Get("Link"))
		}
	}
}

// TestOCINextPagePath: "%" reaches a Link header only in the query the adapter wrote. A path with "%" is refused
// before the core, so it never becomes the path of a Link.
func TestOCINextPagePath(t *testing.T) {
	called := false
	core := &fakeCore{answer: func(req Request) Answer {
		// The token check of a refused path asks the core with a ping, which serves nothing.
		called = called || !req.Ping
		return Answer{Outcome: OutcomeServe, Body: io.NopCloser(strings.NewReader("{}")), Length: 2,
			Next: "artifactType=a%2Fb"}
	}}
	h := New(core, Options{Adapters: []ecosystem.Adapter{&fakeAdapter{typ: "oci"}}})
	for _, path := range []string{"/v2/hub/library/al%70ine/tags/list", "/v2/hub/library/a%2Fb/tags/list",
		"/v2/hub/library/a%25/tags/list"} {
		called = false
		w := do(h, "GET", path, "Authorization", basicGood)
		if w.Code != 404 || w.Result().Header.Get("Link") != "" || called {
			t.Errorf("%s: %d %q, core called %v: %s", path, w.Code, w.Result().Header.Get("Link"), called,
				w.Body)
		}
	}
	w := do(h, "GET", "/v2/hub/library/alpine/referrers/sha256:"+strings.Repeat("a", 64), "Authorization",
		basicGood)
	want := `</v2/hub/library/alpine/referrers/sha256:` + strings.Repeat("a", 64) + `?artifactType=a%2Fb>; rel="next"`
	if !called || w.Result().Header.Get("Link") != want {
		t.Errorf("referrers: %d %q", w.Code, w.Result().Header.Get("Link"))
	}
}
