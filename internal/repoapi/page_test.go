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
