// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package npm

import (
	"encoding/json"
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
	a := New()
	for _, tt := range tests {
		r := a.Refuse(ecosystem.Request{}, tt.code, "message")
		if r.Status != tt.status {
			t.Errorf("Refuse(%q) status = %d, want %d", tt.code, r.Status, tt.status)
		}
		if r.ContentType != "application/json" {
			t.Errorf("Refuse(%q) content type = %q", tt.code, r.ContentType)
		}
	}
}

func TestRefuseBody(t *testing.T) {
	msg := "blocked npm package next 16.5.2 (cooldown-active): it was published 2 days ago and the cooldown is " +
		"3 days.\nRetry after 2026-12-18T18:55:01Z, or ask an admin for an exemption."
	r := New().Refuse(ecosystem.Request{}, "cooldown-active", msg)
	var body struct{ Error string }
	if err := json.Unmarshal(r.Body, &body); err != nil {
		t.Fatal(err)
	}
	want := "cooldown-active: " + strings.Replace(msg, "\n", " ", 1)
	if body.Error != want {
		t.Fatalf("error = %q, want %q", body.Error, want)
	}
}

func TestOneLine(t *testing.T) {
	tests := []struct{ in, want string }{
		{"a b", "a b"},
		{"  a\n\n\tb\r\n", "a b"},
		{"a\x1b[31mb", "a [31mb"},
		{"caf\xc3\xa9 x", "caf x"},
		{"", ""},
	}
	for _, tt := range tests {
		if got := oneLine(tt.in); got != tt.want {
			t.Errorf("oneLine(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
	long := oneLine(strings.Repeat("a ", maxMessageBytes))
	if len(long) > maxMessageBytes || strings.HasSuffix(long, " ") {
		t.Errorf("oneLine of a long text has %d bytes", len(long))
	}
	if got := oneLine(strings.Repeat("b", 2*maxMessageBytes)); len(got) != maxMessageBytes {
		t.Errorf("oneLine of a long word has %d bytes", len(got))
	}
}
