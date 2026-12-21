// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package pypi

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
	a := newAdapter(t)
	for _, tt := range tests {
		r := a.Refuse(ecosystem.Request{}, tt.code, "message")
		if r.Status != tt.status {
			t.Errorf("Refuse(%q) status = %d, want %d", tt.code, r.Status, tt.status)
		}
		if tt.code != "not-found" && (r.Status == 404 || r.Status == 410) {
			t.Errorf("Refuse(%q) sends the client to the next index", tt.code)
		}
		if r.ContentType != "application/problem+json" {
			t.Errorf("Refuse(%q) content type = %q", tt.code, r.ContentType)
		}
	}
}

func TestRefuseBody(t *testing.T) {
	msg := "blocked PyPI package requests 2.32.4 (cooldown-active): it was published 2 days ago and the cooldown " +
		"is 3 days.\nRetry after 2025-06-12T16:43:05Z, or ask an admin for an exemption."
	tests := []struct {
		name, code, message, want string
	}{
		{"block", "cooldown-active", msg,
			`{"status":403,"code":"cooldown-active","detail":"blocked PyPI package requests 2.32.4 (cooldown-active): ` +
				`it was published 2 days ago and the cooldown is 3 days.\nRetry after 2025-06-12T16:43:05Z, or ask an ` +
				`admin for an exemption."}`},
		{"control characters", "deny-list", "a\x00b\x1b[2Jc\td\re\u202ef",
			`{"status":403,"code":"deny-list","detail":"a b [2Jc d e f"}`},
		{"markup", "malware", `<b>"x"</b>`, `{"status":403,"code":"malware","detail":"\u003cb\u003e\"x\"\u003c/b\u003e"}`},
	}
	a := newAdapter(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := string(a.Refuse(ecosystem.Request{}, tt.code, tt.message).Body); got != tt.want {
				t.Fatalf("body =\n%s\nwant\n%s", got, tt.want)
			}
		})
	}
}

func TestRefuseBodyCut(t *testing.T) {
	a := newAdapter(t)
	body := a.Refuse(ecosystem.Request{}, "malware", strings.Repeat("\u00e9", maxDetailLen)).Body
	var p problem
	if err := json.Unmarshal(body, &p); err != nil {
		t.Fatal(err)
	}
	if len(p.Detail) > maxDetailLen || !strings.HasPrefix(p.Detail, "\u00e9") || strings.ContainsRune(p.Detail, 0xfffd) {
		t.Fatalf("detail has %d bytes: %q", len(p.Detail), p.Detail[:10])
	}
	lines := strings.Repeat("x\n", maxDetailLen)
	body = a.Refuse(ecosystem.Request{}, "malware", lines).Body
	if err := json.Unmarshal(body, &p); err != nil || len(p.Detail) > maxDetailLen {
		t.Fatalf("detail has %d bytes, %v", len(p.Detail), err)
	}
}

func TestCut(t *testing.T) {
	tests := []struct {
		in    string
		limit int
		want  string
	}{
		{"abc", 3, "abc"},
		{"abcd", 3, "abc"},
		{"a\u00e9", 2, "a"},
		{"\u00e9", 1, ""},
	}
	for _, tt := range tests {
		if got := cut(tt.in, tt.limit); got != tt.want {
			t.Errorf("cut(%q, %d) = %q, want %q", tt.in, tt.limit, got, tt.want)
		}
	}
}
