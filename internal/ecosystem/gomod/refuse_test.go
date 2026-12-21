// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package gomod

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
	a := New(Options{})
	for _, tt := range tests {
		r := a.Refuse(ecosystem.Request{}, tt.code, "message")
		if r.Status != tt.status {
			t.Errorf("Refuse(%q) status = %d, want %d", tt.code, r.Status, tt.status)
		}
		if tt.code != "not-found" && (r.Status == 404 || r.Status == 410) {
			t.Errorf("Refuse(%q) sends the go command to the next proxy", tt.code)
		}
		if r.ContentType != "text/plain; charset=utf-8" {
			t.Errorf("Refuse(%q) content type = %q", tt.code, r.ContentType)
		}
	}
}

// checkShown fails when the go command would not show all of body: the rules of formatErrorDetail in
// cmd/go/internal/web/api.go, Go 1.27.5.
func checkShown(t *testing.T, body string) {
	t.Helper()
	if !strings.HasSuffix(body, "\n") {
		t.Fatalf("body %q does not end with a line feed", body)
	}
	lines := strings.Split(strings.TrimSuffix(body, "\n"), "\n")
	if len(lines) > maxBodyLines {
		t.Fatalf("body has %d lines, the go command shows %d", len(lines), maxBodyLines)
	}
	shown := 0
	for i, line := range lines {
		if strings.TrimSpace(line) == "" {
			t.Fatalf("line %d is blank: the go command stops there", i)
		}
		for _, c := range []byte(line) {
			if c < ' ' || c > '~' {
				t.Fatalf("line %d has byte %#x", i, c)
			}
		}
		if i > 0 {
			shown += 2
		}
		if shown+len(line) > 8*81 {
			t.Fatalf("line %d passes the byte limit of the go command", i)
		}
		shown += len(line)
	}
}

func TestRefuseBody(t *testing.T) {
	url := "https://mirror.example.org:5477/packages/go/golang/" + strings.Repeat("x", 120)
	tests := []struct {
		name, code, message, want string
	}{
		{"block", "cooldown-active",
			"blocked go module golang.org/x/crypto v0.62.0: it was published 2 days ago and the cooldown is 3 days." +
				"\nRetry after 2026-12-18T17:53:12Z, or ask an admin for an exemption.",
			"cooldown-active: blocked go module golang.org/x/crypto v0.62.0: it was\n" +
				"published 2 days ago and the cooldown is 3 days.\n" +
				"Retry after 2026-12-18T17:53:12Z, or ask an admin for an exemption.\n"},
		{"control characters", "deny-list", "a\x00b\x1bc\td\re\x7f",
			"deny-list: a?b?c d e?\n"},
		{"non-ASCII", "deny-list", "caf\xc3\xa9", "deny-list: caf??\n"},
		{"blank lines dropped", "malware", "one\n\n  \ntwo", "malware: one\ntwo\n"},
		{"long word", "malware", url,
			"malware:\n" + url[:76] + "\n" + url[76:152] + "\n" + url[152:] + "\n"},
	}
	a := New(Options{})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := string(a.Refuse(ecosystem.Request{}, tt.code, tt.message).Body)
			if body != tt.want {
				t.Fatalf("body =\n%q\nwant\n%q", body, tt.want)
			}
			checkShown(t, body)
		})
	}
}

func TestRefuseBodyCut(t *testing.T) {
	body := string(New(Options{}).Refuse(ecosystem.Request{}, "malware", strings.Repeat("word ", 400)).Body)
	checkShown(t, body)
	if n := strings.Count(body, "\n"); n != maxBodyLines {
		t.Fatalf("body has %d lines, want %d", n, maxBodyLines)
	}
}
