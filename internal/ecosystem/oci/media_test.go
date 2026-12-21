// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oci

import (
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

func TestMediaType(t *testing.T) {
	for _, mt := range mediaTypes {
		got, err := New().MediaType([]byte(`{"schemaVersion":2,"mediaType":"` + mt + `","layers":[]}`))
		if err != nil || got != mt {
			t.Errorf("MediaType of %s = %q, %v", mt, got, err)
		}
	}
	for _, m := range []string{
		`{"schemaVersion":2,"layers":[]}`,
		`{"schemaVersion":1,"mediaType":"` + MediaOCIManifest + `"}`,
		`{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v1+prettyjws"}`,
		`{"schemaVersion":2,"mediaType":"text/html"}`,
		`not json`,
		`{"schemaVersion":2,"mediaType":"` + MediaOCIIndex + `","x":"` +
			strings.Repeat("a", ecosystem.MaxManifestSize) + `"}`,
		`{"schemaVersion":2,"mediaType":"` + MediaOCIManifest + `","MEDIATYPE":"` + MediaOCIIndex + `"}`,
		`{"schemaVersion":2,"mediaType":"` + MediaOCIManifest + `","mediaType":"` + MediaOCIIndex + `"}`,
		`{"schemaVersion":2,"SchemaVersion":2,"mediaType":"` + MediaOCIManifest + `"}`,
		`{"schemaVersion":2,"mediaType":"` + MediaOCIManifest + `"} {}`,
		`{"schemaVersion":"2","mediaType":"` + MediaOCIManifest + `"}`,
		`[]`,
	} {
		if got, err := New().MediaType([]byte(m)); err == nil {
			t.Errorf("MediaType(%.60s) = %q", m, got)
		}
	}
	if !strings.Contains(ManifestAccept, MediaOCIIndex+", ") || strings.Count(ManifestAccept, ",") != 3 {
		t.Errorf("accept %q", ManifestAccept)
	}
}
