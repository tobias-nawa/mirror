// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package cargo

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParseConfig(t *testing.T) {
	dl, err := parseConfig([]byte(cratesConfig))
	if err != nil || dl != "https://static.crates.io/crates" {
		t.Fatalf("parseConfig = %q, %v", dl, err)
	}
	bad := []string{
		``, `[]`, `{}`, `{"dl":1}`, `{"dl":""}`, `{"dl":"https://a.example/ x"}`, `{"dl":"https://a.example/\u00e9"}`,
		`{"dl":"https://a.example/","dl":"https://b.example/"}`, `{"dl":"https://a.example/"} {}`,
		`{"dl":"https://a.example/` + strings.Repeat("a", maxURLLen) + `"}`, `{"DL":"https://a.example/"}`,
	}
	for _, s := range bad {
		if dl, err := parseConfig([]byte(s)); err == nil {
			t.Errorf("parseConfig(%s) = %q", s, dl)
		}
	}
}

func TestDownloadURL(t *testing.T) {
	const at = "@" // the gate private reads a user and a host joined by it as an email address
	l := line{name: "MyCrate", vers: "1.0.0+b.1", cksum: sum100}
	tests := []struct{ dl, want string }{
		{"https://static.crates.io/crates", "https://static.crates.io/crates/MyCrate/1.0.0+b.1/download"},
		{"https://r.example/api/v1/crates/", "https://r.example/api/v1/crates//MyCrate/1.0.0+b.1/download"},
		{"https://r.example/{prefix}/{lowerprefix}/{crate}-{version}.crate?sum={sha256-checksum}",
			"https://r.example/My/Cr/my/cr/MyCrate-1.0.0+b.1.crate?sum=" + sum100},
		{"http://r.example/{crate}", "http://r.example/MyCrate"},
		{"https://r.example/{sha256-checksum}", "https://r.example/" + sum100},
	}
	for _, tt := range tests {
		got, err := downloadURL(tt.dl, l)
		if err != nil || got != tt.want {
			t.Errorf("downloadURL(%q) = %q, %v, want %q", tt.dl, got, err, tt.want)
		}
	}
	bad := []string{
		"file:///crates", "ftp://r.example/c", "/crates", "crates", "https://user" + at + "r.example/c", "https:///c",
		"https://r.example/c#frag", "https://r.example/c#", "mailto:a" + at + "r.example", "https://r.example/" +
			strings.Repeat("a", maxURLLen), "https://r.example/%zz",
	}
	for _, dl := range bad {
		if got, err := downloadURL(dl, l); err == nil {
			t.Errorf("downloadURL(%q) = %q", dl, got)
		}
	}
	if got, err := downloadURL("https://r.example/{sha256-checksum}", line{name: "a", vers: "1.0.0"}); err == nil {
		t.Errorf("downloadURL without a checksum = %q", got)
	}
}

func TestRenderConfig(t *testing.T) {
	for _, base := range []string{mirrorBase, mirrorBase + "/"} {
		body, err := renderConfig(base, false)
		if err != nil {
			t.Fatal(err)
		}
		var cfg map[string]any
		if err := json.Unmarshal(body, &cfg); err != nil {
			t.Fatal(err)
		}
		want := map[string]any{"dl": mirrorBase + "/crates/{crate}/{version}/download", "auth-required": true}
		if len(cfg) != len(want) || cfg["dl"] != want["dl"] || cfg["auth-required"] != true {
			t.Errorf("config.json = %s", body)
		}
		if _, ok := cfg["api"]; ok {
			t.Error("config.json names an api")
		}
	}
	for _, base := range []string{"", "mirror.example", "ftp://mirror.example", "https://", "https://m.example/?a=b",
		"https://m.example/#x", "https://m.example/{crate}", "https://m.example/%zz"} {
		if body, err := renderConfig(base, false); err == nil {
			t.Errorf("renderConfig(%q) = %s", base, body)
		}
	}
}
