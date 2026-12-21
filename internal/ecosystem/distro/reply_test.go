// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package distro

import (
	"strings"
	"testing"
)

func TestReply(t *testing.T) {
	tests := []struct {
		code   string
		status int
	}{
		{"not-found", 404}, {"format-unsupported", 502}, {"storage-full", 503}, {"hash-missing", 403},
		{"unknown", 500},
	}
	for _, tt := range tests {
		r := Reply(tt.code, "the\treason\x00")
		if r.Status != tt.status || string(r.Body) != tt.code+": the reason\n" || r.ContentType != MediaText {
			t.Errorf("Reply(%q) = %d %q %q", tt.code, r.Status, r.Body, r.ContentType)
		}
	}
	long := Reply("not-found", strings.Repeat("x", 2*maxMessageBytes))
	if len(long.Body) != maxMessageBytes+1 {
		t.Errorf("a long message has %d bytes", len(long.Body))
	}
	if got := Printable(" a\nb\u00e4 ", 10); got != "a\nb" {
		t.Errorf("Printable = %q", got)
	}
}
