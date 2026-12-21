// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package maven

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

func TestStatusOf(t *testing.T) {
	tests := map[string]int{
		"not-found": 404, "upstream-unavailable": 502, "size-limit": 502, "download-mismatch": 502,
		"download-invalid": 502, "format-unsupported": 502, "no-quorum": 503, "policy-unavailable": 503,
		"feed-unavailable":  503,
		"audit-unavailable": 503, "storage-full": 503, "private-namespace": 403, "deny-list": 403, "malware": 403, "hash-missing": 403,
		"hash-mismatch": 403, "install-script": 403, "publish-time-missing": 403, "cooldown-active": 403,
		"quarantined": 403, "ok": 500, "": 500,
	}
	for code, want := range tests {
		if got := statusOf(code); got != want {
			t.Errorf("statusOf(%q) = %d, want %d", code, got, want)
		}
	}
}

// TestRefuse checks the block answer in the form maven-resolver reads: Content-Type exactly
// application/problem+json, and a JSON object whose status is a number and whose title and detail are strings.
// Maven 3.9.11 and later prints "RFC9457Payload {type=about:blank, status=403, title='<code>, detail='<message>,
// instance=null}" from it.
func TestRefuse(t *testing.T) {
	a := newAdapter(t)
	req := parse(t, a, guavaJar)
	msg := "blocked maven package com.google.guava:guava 33.8.0-jre (cooldown-active): it was published 2 days ago " +
		"and the cooldown is 3 days.\nRetry after 2026-11-05T18:06:39Z, or ask an admin for an exemption."
	r := a.Refuse(req, "cooldown-active", msg)
	if r.Status != 403 || r.ContentType != "application/problem+json" {
		t.Fatalf("Refuse = %d %q", r.Status, r.ContentType)
	}
	var got map[string]any
	if err := json.Unmarshal(r.Body, &got); err != nil {
		t.Fatal(err)
	}
	if got["status"] != float64(403) || got["title"] != "cooldown-active" || got["detail"] != msg || len(got) != 3 {
		t.Errorf("Refuse body = %s", r.Body)
	}
}

// The text keeps printable ASCII and line feeds only and is cut at the limit.
func TestRefuseCleansTheMessage(t *testing.T) {
	a := newAdapter(t)
	r := a.Refuse(ecosystem.Request{}, "not-found\x1b[2J", " a\x1b]0;x\x07b \r\n c\u00e9 \n"+strings.Repeat("x", 3000))
	var got problem
	if err := json.Unmarshal(r.Body, &got); err != nil {
		t.Fatal(err)
	}
	if r.Status != 500 || got.Title != "not-found [2J" || !strings.HasPrefix(got.Detail, "a ]0;x b\nc") ||
		len(got.Detail) > maxDetailLen || strings.ContainsAny(got.Detail, "\x1b\x07\r") {
		t.Errorf("Refuse = %d %+v", r.Status, got)
	}
}
