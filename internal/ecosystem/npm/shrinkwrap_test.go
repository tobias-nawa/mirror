// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package npm

import (
	"errors"
	"strconv"
	"strings"
	"testing"
)

const tarballURL = `"https://registry.npmjs.org/a/-/a-1.0.0.tgz"`

func TestShrinkwrapExternal(t *testing.T) {
	tests := []struct {
		name string
		doc  string
		want bool
	}{
		{"empty object", `{}`, false},
		{"null forms", `{"packages":null,"dependencies":null}`, false},
		{"root package only", `{"lockfileVersion":3,"packages":{"":{"name":"p","version":"1.0.0"}}}`, false},
		{"registry tarball", `{"packages":{"node_modules/a":{"version":"1.0.0","resolved":` + tarballURL + `}}}`,
			false},
		{"nested node_modules", `{"packages":{"node_modules/a/node_modules/b":{"version":"2.0.0"}}}`, false},
		{"version without resolved", `{"packages":{"node_modules/a":{"version":"1.0.0"}}}`, false},
		{"resolved without version", `{"packages":{"node_modules/a":{"resolved":` + tarballURL + `}}}`, false},
		{"dev entry from the registry", `{"packages":{"node_modules/a":{"version":"1.0.0","dev":true}}}`, false},
		{"neither version nor resolved", `{"packages":{"node_modules/a":{}}}`, true},
		{"git resolved", `{"packages":{"node_modules/a":{"version":"1.0.0",` +
			`"resolved":"git+ssh://h.example/u/a.git#0123abc"}}}`, true},
		{"other host", `{"packages":{"node_modules/a":{"version":"1.0.0",` +
			`"resolved":"https://evil.example/a-1.0.0.tgz"}}}`, true},
		{"registry over http", `{"packages":{"node_modules/a":{"resolved":"http://registry.npmjs.org/a/-/a.tgz"}}}`,
			true},
		{"registry with a port", `{"packages":{"node_modules/a":{"resolved":"https://registry.npmjs.org:444/a"}}}`,
			true},
		{"registry with a user", `{"packages":{"node_modules/a":{"resolved":"https://u:@registry.npmjs.org/a"}}}`,
			true},
		{"registry with a query", `{"packages":{"node_modules/a":{"resolved":"https://registry.npmjs.org/a?x"}}}`,
			true},
		{"registry look-alike", `{"packages":{"node_modules/a":{"resolved":"https://registry.npmjs.org.evil/a"}}}`,
			true},
		{"resolved with a space", `{"packages":{"node_modules/a":{"resolved":"https://registry.npmjs.org/a b"}}}`,
			true},
		{"resolved too long", `{"packages":{"node_modules/a":{"resolved":"https://registry.npmjs.org/` +
			strings.Repeat("a", maxURLLen) + `"}}}`, true},
		{"resolved not a string", `{"packages":{"node_modules/a":{"version":"1.0.0","resolved":1}}}`, true},
		{"file resolved", `{"packages":{"node_modules/a":{"resolved":"file:../a"}}}`, true},
		{"link", `{"packages":{"node_modules/a":{"resolved":"../a","link":true}}}`, true},
		{"folder outside node_modules", `{"packages":{"../a":{"version":"1.0.0"}}}`, true},
		{"bundled", `{"packages":{"node_modules/a":{"version":"1.0.0","inBundle":true}}}`, true},
		{"entry not an object", `{"packages":{"node_modules/a":"1.0.0"}}`, true},
		{"packages not an object", `{"packages":[]}`, true},
		{"version 1 registry", `{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","resolved":` +
			tarballURL + `,"dependencies":{"b":{"version":"2.0.0"}}}}}`, false},
		{"version 1 alias", `{"dependencies":{"a":{"version":"npm:b@1.0.0"}}}`, false},
		{"version 1 git version", `{"dependencies":{"a":{"version":"github:u/a#0123abc"}}}`, true},
		{"version 1 file version", `{"dependencies":{"a":{"version":"file:../a"}}}`, true},
		{"version 1 without version", `{"dependencies":{"a":{"resolved":` + tarballURL + `}}}`, true},
		{"version 1 nested git", `{"dependencies":{"a":{"version":"1.0.0","dependencies":` +
			`{"b":{"version":"git+https://h.example/b.git"}}}}}`, true},
		{"version 1 bundled", `{"dependencies":{"a":{"version":"1.0.0","bundled":true}}}`, true},
		{"version 1 nested not an object", `{"dependencies":{"a":{"version":"1.0.0","dependencies":[]}}}`, true},
		{"both forms, only the old one names git", `{"packages":{"node_modules/a":{"version":"1.0.0"}},` +
			`"dependencies":{"a":{"version":"github:u/a"}}}`, true},
	}
	for _, tt := range tests {
		got, err := ShrinkwrapExternal([]byte(tt.doc))
		if err != nil || got != tt.want {
			t.Errorf("%s: ShrinkwrapExternal = %v, %v, want %v", tt.name, got, err, tt.want)
		}
	}
}

func TestShrinkwrapLimits(t *testing.T) {
	entries := func(form, prefix string) string {
		b := &strings.Builder{}
		b.WriteString(`{"` + form + `":{`)
		for i := range maxShrinkwrapEntries + 1 {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`"` + prefix + strconv.Itoa(i) + `":{"version":"1.0.0"}`)
		}
		b.WriteString(`}}`)
		return b.String()
	}
	nested := func(n int) string {
		return "{" + strings.Repeat(`"dependencies":{"a":{"version":"1.0.0",`, n) + `"x":1` +
			strings.Repeat(`}}`, n) + "}"
	}
	if got, err := ShrinkwrapExternal([]byte(nested(maxShrinkwrapDepth))); got || err != nil {
		t.Errorf("nesting at the limit: %v, %v", got, err)
	}
	deep := nested(maxShrinkwrapDepth + 1)
	big := `{"x":"` + strings.Repeat("a", MaxShrinkwrapBytes) + `"}`
	tests := []struct {
		name string
		doc  string
		want error
	}{
		{"over the size", big, errShrinkwrapSize},
		{"too many packages", entries("packages", "node_modules/a"), errShrinkwrapEntries},
		{"too many dependencies", entries("dependencies", "a"), errShrinkwrapEntries},
		{"too deep", deep, errShrinkwrapDepth},
		{"not JSON", `{"packages":`, errShrinkwrapObject},
		{"not an object", `[]`, errShrinkwrapObject},
		{"data after the object", `{} {}`, errShrinkwrapObject},
	}
	for _, tt := range tests {
		got, err := ShrinkwrapExternal([]byte(tt.doc))
		if !errors.Is(err, tt.want) || !got {
			t.Errorf("%s: ShrinkwrapExternal = %v, %v, want true, %v", tt.name, got, err, tt.want)
		}
	}
}

func TestIsShrinkwrapEntry(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"package/npm-shrinkwrap.json", true},
		{"node-a/npm-shrinkwrap.json", true},
		{"package/NPM-Shrinkwrap.JSON", true},
		{"npm-shrinkwrap.json", false},
		{"package/lib/npm-shrinkwrap.json", false},
		{"package/package-lock.json", false},
		{"package/npm-shrinkwrap.json.bak", false},
	}
	for _, tt := range tests {
		if got := IsShrinkwrapEntry(tt.name); got != tt.want {
			t.Errorf("IsShrinkwrapEntry(%q) = %v, want %v", tt.name, got, tt.want)
		}
	}
}

// FuzzShrinkwrapExternal feeds shrinkwrap files to the reader. It must not panic, a file it cannot read never
// passes, and the answer depends on the content only.
func FuzzShrinkwrapExternal(f *testing.F) {
	for _, s := range []string{`{}`, `{"packages":{"node_modules/a":{"version":"1.0.0","resolved":` + tarballURL +
		`}}}`, `{"dependencies":{"a":{"version":"1.0.0","dependencies":{"b":{"version":"2.0.0"}}}}}`,
		`{"packages":{"node_modules/a":{"resolved":"git+ssh://h/a.git"}}}`, `[`, `{"packages":{"":{}}}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		external, err := ShrinkwrapExternal(data)
		if err != nil && !external {
			t.Fatalf("an error with external false: %v", err)
		}
		if again, err2 := ShrinkwrapExternal(data); again != external || (err == nil) != (err2 == nil) {
			t.Fatalf("two reads differ: %v %v, then %v %v", external, err, again, err2)
		}
	})
}
