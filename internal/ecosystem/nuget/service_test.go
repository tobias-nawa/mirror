// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package nuget

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

func TestParseService(t *testing.T) {
	both := `{"version":"3.0.0","resources":[` +
		`{"@id":"https://a.example/reg3.4/","@type":"RegistrationsBaseUrl/3.4.0"},` +
		`{"@id":"https://a.example/versioned/","@type":"RegistrationsBaseUrl/Versioned","clientVersion":"4.3.0"},` +
		`{"@id":"https://a.example/reg3.6","@type":"RegistrationsBaseUrl/3.6.0"},` +
		`{"@id":"https://a.example/second/","@type":"RegistrationsBaseUrl/3.6.0"}]}`
	tests := []struct{ name, doc, want string }{
		{"3.6.0 first", both, "https://a.example/reg3.6/"},
		{"nuget.org layout", serviceDoc("RegistrationsBaseUrl/3.6.0", upHive), upHive},
		{"fallback", serviceDoc("RegistrationsBaseUrl", "https://b.example/r/"), "https://b.example/r/"},
		{"unusable 3.6.0 is skipped", `{"version":"3.1.0","resources":[` +
			`{"@id":"https://u:p` + `@a.example/r/","@type":"RegistrationsBaseUrl/3.6.0"},` +
			`{"@id":"https://a.example/r/?x=1","@type":"RegistrationsBaseUrl/3.6.0"},` +
			`{"@id":"ftp://a.example/r/","@type":"RegistrationsBaseUrl/3.6.0"},` +
			`{"@id":"https://a.example/r/#f","@type":"RegistrationsBaseUrl/3.6.0"},` +
			`{"@id":7,"@type":"RegistrationsBaseUrl/3.6.0"},"x",` +
			`{"@id":"https://a.example/old/","@type":"RegistrationsBaseUrl/3.0.0-rc"}]}`, "https://a.example/old/"},
	}
	for _, tt := range tests {
		got, err := parseService([]byte(tt.doc))
		if err != nil || got != tt.want {
			t.Errorf("%s: parseService = %q, %v, want %q", tt.name, got, err, tt.want)
		}
	}
	many := `{"version":"3.0.0","resources":[` + strings.Repeat(`{},`, maxResources) + `{}]}`
	for _, bad := range []string{"", "[]", "null", `{"resources":[]}`, `{"version":"2.0.0","resources":[]}`,
		`{"version":"3.0.0"}`, `{"version":"3.0.0","resources":{}}`, `{"version":"3.0.0","resources":[]}`,
		serviceDoc("PackageBaseAddress/3.0.0", upFlat), serviceDoc("RegistrationsBaseUrl/Versioned", upHive), many} {
		if got, err := parseService([]byte(bad)); err == nil {
			t.Errorf("parseService(%.60q) = %q, want an error", bad, got)
		}
	}
}

func TestRenderService(t *testing.T) {
	a := newAdapter(t)
	for _, base := range []string{mirrorURL, mirrorURL + "/"} {
		var b bytes.Buffer
		if err := a.Render(&b, parse(t, a, "index.json"), noMetadata(), nil, base); err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Version   string     `json:"version"`
			Resources []resource `json:"resources"`
		}
		if err := json.Unmarshal(b.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		want := []resource{
			{mirrorURL + "/flat/", "PackageBaseAddress/3.0.0", ""},
			{mirrorURL + "/registration/", "RegistrationsBaseUrl/3.6.0", ""},
		}
		if doc.Version != "3.0.0" || len(doc.Resources) != len(want) {
			t.Fatalf("service index %s", b.String())
		}
		for i, r := range doc.Resources {
			if r.ID != want[i].ID || r.Type != want[i].Type || r.Comment == "" {
				t.Errorf("resource %d = %+v, want %+v", i, r, want[i])
			}
		}
	}
}

func noMetadata() ecosystem.Metadata { return ecosystem.Metadata{} }
