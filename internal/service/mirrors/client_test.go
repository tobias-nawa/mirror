// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package mirrors

import (
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
)

func TestClientSetup(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.set(func(s *config.Settings) { s.Repository.PublicURL = "https://mirror.example.org:6477" })
	c, err := f.ops.ClientSetup(f.ctx, f.reader, "npm-main")
	if err != nil || c.RepositoryURL != "https://mirror.example.org:6477/npm/npm-main/" || len(c.Snippets) != 2 ||
		!strings.Contains(c.Snippets[0].Content, "//mirror.example.org:6477/npm/npm-main/:_authToken=${MIRROR_TOKEN}") {
		t.Fatalf("setup %+v %v", c, err)
	}
	if c.CA.Needed != (f.api.Settings().Repository.TLS == config.TLSMirrorCA) ||
		c.CA.Needed && (len(c.CA.SHA256Fingerprint) != 64 || c.CA.Certificate != caPath) {
		t.Errorf("ca %+v", c.CA)
	}
	if _, err := f.ops.ClientSetup(f.ctx, f.writer, "npm-main"); code(err) != service.ProblemForbidden {
		t.Errorf("without packages.read: %v", err)
	}
	if _, err := f.ops.ClientSetup(f.ctx, f.reader, "nobody"); code(err) != service.ProblemNotFound {
		t.Errorf("unknown: %v", err)
	}
	f.set(func(s *config.Settings) { s.Repository.PublicURL, s.TLS.Names = "", nil })
	if _, err := f.ops.ClientSetup(f.ctx, f.reader, "npm-main"); code(err) != service.ProblemInternal {
		t.Errorf("without an address: %v", err)
	}
}

// TestSnippets checks the snippets of each type against docs/screens/client-setup.md: the address, the token as a
// placeholder or not at all, and the CA where the client reads a file.
func TestSnippets(t *testing.T) {
	t.Parallel()
	base := snippetInput{url: "https://m.example:6477/T/x/", host: "m.example", hostPort: "m.example:6477",
		token: true, ca: true}
	for _, c := range []struct {
		typ  string
		want []string
	}{
		{"go", []string{"go env -w 'GOPROXY=https://m.example:6477/T/x'\n", "go env -w 'GONOSUMDB=example.com/corp/*'",
			"machine m.example\n", "machine m.example:6477\n", "password <token>"}},
		{"npm", []string{"registry=https://m.example:6477/T/x/", "cafile=<path of ca.crt>", "MIRROR_TOKEN='<token>'"}},
		{"pypi", []string{"index-url = https://m.example:6477/T/x/simple/", "cert = <path of ca.crt>", "machine"}},
		{"cargo", []string{`index = "sparse+https://m.example:6477/T/x/"`, `cainfo = "<path of ca.crt>"`,
			"CARGO_REGISTRIES_MIRROR_TOKEN='<token>'"}},
		{"nuget", []string{`value="https://m.example:6477/T/x/index.json"`, "%MIRROR_TOKEN%"}},
		{"maven", []string{"<url>https://m.example:6477/T/x/</url>", "${env.MIRROR_TOKEN}", "keytool"}},
	} {
		in := base
		in.typ, in.private = c.typ, []string{"example.com/corp/*"}
		all := joined(snippets(in))
		for _, w := range c.want {
			if !strings.Contains(all, w) {
				t.Errorf("%s: no %q in\n%s", c.typ, w, all)
			}
		}
		in.token, in.ca, in.hostPort = false, false, "m.example"
		all = joined(snippets(in))
		if strings.Contains(all, "TOKEN") || strings.Contains(all, "<token>") || strings.Contains(all, "ca.crt") ||
			strings.Contains(all, "machine") {
			t.Errorf("%s without token and CA:\n%s", c.typ, all)
		}
	}
	if got := snippets(snippetInput{typ: "oci"}); got == nil || len(got) != 0 {
		t.Errorf("oci: %v", got)
	}
}

func joined(s []Snippet) string {
	var b strings.Builder
	for _, x := range s {
		b.WriteString(x.Client + " " + x.File + "\n" + x.Content)
	}
	return b.String()
}

// TestSnippetsQuote: no text of the address or of a namespace leaves its value in a shell line or a file.
func TestSnippetsQuote(t *testing.T) {
	t.Parallel()
	hostile := "https://m.example/x';id;$(id)|cat&<a>\"\n/"
	in := snippetInput{url: hostile, host: "m.example", hostPort: "m.example", token: true, ca: true,
		private: []string{"example.com/corp/*", "a;id", "b$(id)", "c|cat", "d,e", "f g"}}
	for _, typ := range []string{"go", "npm", "cargo", "nuget", "maven"} {
		in.typ = typ
		for _, sn := range snippets(in) {
			switch sn.File {
			case "shell":
				checkShell(t, typ, sn.Content)
			case "settings.xml", "nuget.config":
				if strings.Contains(sn.Content, "<a>") || strings.Contains(sn.Content, "&<") {
					t.Errorf("%s: XML not escaped:\n%s", typ, sn.Content)
				}
			case "config.toml":
				if !strings.Contains(sn.Content, `\"\u000A`) {
					t.Errorf("%s: TOML not escaped:\n%s", typ, sn.Content)
				}
			}
		}
	}
}

// checkShell checks that every value of a shell snippet is single-quoted, and that GONOSUMDB holds only the module
// path pattern.
func checkShell(t *testing.T, typ, content string) {
	t.Helper()
	if strings.Contains(content, "GONOSUMDB") && !strings.Contains(content, "go env -w 'GONOSUMDB=example.com/corp/*'\n") {
		t.Errorf("%s: %s", typ, content)
	}
	// Outside the quotes, no character that a shell reads as syntax; \' is the escaped quote of shQuote.
	var outside strings.Builder
	quoted := false
	for i := 0; i < len(content); i++ {
		switch c := content[i]; {
		case c == '\'':
			quoted = !quoted
		case quoted:
		case c == '\\':
			i++ // an escaped character is no syntax
		default:
			outside.WriteByte(c)
		}
	}
	if quoted || strings.ContainsAny(outside.String(), ";$|&<>()`\"") {
		t.Errorf("%s: unquoted syntax in %q", typ, content)
	}
}
