// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oci

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

func TestRefuse(t *testing.T) {
	manifest := ecosystem.Request{Kind: ecosystem.KindFile, Form: ecosystem.FormManifest}
	blob := ecosystem.Request{Kind: ecosystem.KindFile, Form: formBlob}
	tag := ecosystem.Request{Kind: ecosystem.KindMetadata, Form: ecosystem.FormManifest}
	tags := ecosystem.Request{Kind: ecosystem.KindMetadata, Form: formTags}
	cases := []struct {
		req    ecosystem.Request
		code   string
		status int
		oci    string
	}{
		{manifest, ecosystem.CodeNotFound, 404, errManifestUnknown},
		{tag, ecosystem.CodeNotFound, 404, errManifestUnknown},
		{blob, ecosystem.CodeNotFound, 404, errBlobUnknown},
		{tags, ecosystem.CodeNotFound, 404, errNameUnknown},
		{ecosystem.Request{}, ecosystem.CodeNotFound, 404, errNameUnknown},
		{blob, "hash-mismatch", 403, errDenied},
		{tag, "deny-list", 403, errDenied},
		{blob, ecosystem.CodeUpstreamUnavailable, 502, errUnavailable},
		{blob, "storage-full", 503, errUnavailable},
		{blob, "no-such-code", 500, errUnknown},
	}
	for _, c := range cases {
		r := New().Refuse(c.req, c.code, "line one\nline\x1b[31m two")
		var body struct {
			Errors []struct{ Code, Message string }
		}
		if err := json.Unmarshal(r.Body, &body); err != nil || r.Status != c.status || r.ContentType != mediaError ||
			len(body.Errors) != 1 || body.Errors[0].Code != c.oci ||
			body.Errors[0].Message != c.code+": line one line [31m two" {
			t.Errorf("Refuse(%s) = %d %s, %v", c.code, r.Status, r.Body, err)
		}
	}
	long := New().Refuse(blob, "deny-list", strings.Repeat("x", 2*maxMessageBytes))
	if len(long.Body) > maxMessageBytes+100 {
		t.Errorf("a long message is %d bytes", len(long.Body))
	}
}
