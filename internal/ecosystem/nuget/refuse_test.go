// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package nuget

import (
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

func TestRefuse(t *testing.T) {
	a := newAdapter(t)
	req := parse(t, a, "flat/newtonsoft.json/14.0.1-beta2/newtonsoft.json.14.0.1-beta2.nupkg")
	tests := []struct {
		code   string
		status int
	}{
		{ecosystem.CodeNotFound, 404},
		{ecosystem.CodeUpstreamUnavailable, 502},
		{ecosystem.CodeSizeLimit, 502},
		{"download-mismatch", 502},
		{"download-invalid", 502},
		{"format-unsupported", 502},
		{"no-quorum", 503},
		{"storage-full", 503},
		{"cooldown-active", 403},
		{"publish-time-missing", 403},
		{"hash-missing", 403},
		{"hash-mismatch", 403},
		{"malware", 403},
		{"deny-list", 403},
		{"something-new", 500},
	}
	for _, tt := range tests {
		r := a.Refuse(req, tt.code, "blocked NuGet package newtonsoft.json 14.0.1-beta2: it was published 1 day ago")
		want := "mirror: " + tt.code + ": blocked NuGet package newtonsoft.json 14.0.1-beta2: it was published 1 day ago"
		if r.Status != tt.status || string(r.Body) != want+"\n" || r.Notice != want ||
			r.NoticeHeader != "X-NuGet-Warning" || r.ContentType != "text/plain; charset=utf-8" {
			t.Errorf("Refuse(%s) = %+v", tt.code, r)
		}
	}
}

// The text of a refusal is one line of printable ASCII, so it fits a header and reaches no terminal as a control
// sequence.
func TestRefuseOneLine(t *testing.T) {
	a := newAdapter(t)
	tests := []struct{ in, want string }{
		{"wait\n2 days", "mirror: cooldown-active: wait 2 days"},
		{"  a \x1b[31m b\r\n", "mirror: cooldown-active: a [31m b"},
		{"caf\u00e9 \u202e", "mirror: cooldown-active: caf"},
	}
	for _, tt := range tests {
		r := a.Refuse(ecosystem.Request{}, "cooldown-active", tt.in)
		if r.Notice != tt.want {
			t.Errorf("Refuse(%q) notice %q, want %q", tt.in, r.Notice, tt.want)
		}
	}
	r := a.Refuse(ecosystem.Request{}, "cooldown-active", strings.Repeat("ab ", maxMessageBytes))
	if len(r.Notice) > maxMessageBytes || strings.HasSuffix(r.Notice, " ") {
		t.Errorf("notice of %d bytes ends with %q", len(r.Notice), r.Notice[len(r.Notice)-3:])
	}
}
