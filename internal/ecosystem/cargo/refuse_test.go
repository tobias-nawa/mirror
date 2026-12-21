// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package cargo

import (
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

func TestRefuseStatus(t *testing.T) {
	tests := []struct {
		code   string
		status int
	}{
		{"not-found", 404},
		{"upstream-unavailable", 502},
		{"size-limit", 502},
		{"download-mismatch", 502},
		{"download-invalid", 502},
		{"format-unsupported", 502},
		{"no-quorum", 503},
		{"policy-unavailable", 503},
		{"feed-unavailable", 503},
		{"audit-unavailable", 503},
		{"storage-full", 503},
		{"private-namespace", 403},
		{"deny-list", 403},
		{"malware", 403},
		{"hash-missing", 403},
		{"hash-mismatch", 403},
		{"install-script", 403},
		{"publish-time-missing", 403},
		{"cooldown-active", 403},
		{"quarantined", 403},
		{"no-such-code", 500},
		{"", 500},
	}
	a := newAdapter(t)
	for _, tt := range tests {
		r := a.Refuse(ecosystem.Request{}, tt.code, "message")
		if r.Status != tt.status || r.ContentType != MediaIndex {
			t.Errorf("Refuse(%q) = %d %q, want %d", tt.code, r.Status, r.ContentType, tt.status)
		}
	}
}

// TestRefuseBody uses the message of the core as cargo 1.97.1 printed it below "got 403" and "body:" in a test
// against a local index on 2026-12-18.
func TestRefuseBody(t *testing.T) {
	msg := "blocked cargo crate gamma 1.0.0 (cooldown-active): it was published 2 days ago and the cooldown is " +
		"3 days.\nRetry after 2026-12-20T20:59:52Z, or ask an admin for an exemption."
	r := newAdapter(t).Refuse(ecosystem.Request{}, "cooldown-active", msg)
	if want := "cooldown-active: " + msg + "\n"; string(r.Body) != want {
		t.Errorf("body = %q, want %q", r.Body, want)
	}
}

func TestPrintable(t *testing.T) {
	tests := []struct{ in, want string }{
		{"a b", "a b"},
		{"  a\r\n\tb  \n", "a\nb"},
		{"a\x1b[31mb", "a [31mb"},
		{"caf\xc3\xa9 x", "caf   x"},
		{"\x00\x07", ""},
	}
	for _, tt := range tests {
		if got := printable(tt.in, maxMessageBytes); got != tt.want {
			t.Errorf("printable(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
	if got := printable(strings.Repeat("ab ", maxMessageBytes), maxMessageBytes); len(got) > maxMessageBytes {
		t.Errorf("printable of a long text has %d bytes", len(got))
	}
}
