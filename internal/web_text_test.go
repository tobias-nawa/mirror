// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/i18n"
)

// webDirs are the packages that render the web UIs.
var webDirs = []string{"web", "userweb", "adminweb"}

// webFiles returns the files of the web packages whose name ends in suffix, tests left out.
func webFiles(t *testing.T, suffix string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, dir := range webDirs {
		err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, suffix) || strings.HasSuffix(path, "_test.go") {
				return err
			}
			data, err := os.ReadFile(path)
			out[filepath.ToSlash(path)] = string(data)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(out) == 0 {
		t.Fatalf("no %s file in %v", suffix, webDirs)
	}
	return out
}

var (
	// templateKey is a text key in a template: the first argument of the function t or m.
	templateKey = regexp.MustCompile(`(?:\{\{-?\s*|\()[tm]\s+"([^"]+)"`)
	// codeKey is a text key in Go code: a string constant with a prefix of docs/concepts/13-languages.md, "Keys".
	codeKey = regexp.MustCompile(`"((?:common|unit|status|reason|login|dashboard|tokens|exemptions|users-roles|audit-log|` +
		`mirror-detail|mirror-add|mirrors-list|client-setup)\.[a-z0-9._-]+)"`)
)

// TestWebTextKeys checks that every key the web UIs use is in the English source file, and that every key of the
// file is used (docs/concepts/13-languages.md, "Checks").
func TestWebTextKeys(t *testing.T) {
	c, err := i18n.LoadEmbedded(func(err error) { t.Error(err) })
	if err != nil {
		t.Fatal(err)
	}
	used := map[string]bool{}
	for _, text := range webFiles(t, ".html") {
		for _, m := range templateKey.FindAllStringSubmatch(text, -1) {
			used[m[1]] = true
		}
	}
	for _, text := range webFiles(t, ".go") {
		for _, m := range codeKey.FindAllStringSubmatch(text, -1) {
			used[m[1]] = true
		}
	}
	keys := c.Keys()
	for key := range used {
		if !slices.Contains(keys, key) {
			t.Errorf("the web UIs use %q, which internal/i18n/text/en.xlf lacks", key)
		}
	}
	for _, key := range keys {
		if !used[key] {
			t.Errorf("internal/i18n/text/en.xlf has %q, which no web UI uses", key)
		}
	}
}

// inline finds the code a strict CSP refuses: a script element with content or without src, a style element or
// attribute, an event handler attribute, and a javascript: address.
var inline = []struct {
	what string
	re   *regexp.Regexp
}{
	{"a script element without src", regexp.MustCompile(`(?i)<script(\s[^>]*)?>`)},
	{"a style element", regexp.MustCompile(`(?i)<style\b`)},
	{"a style attribute", regexp.MustCompile(`(?i)\sstyle\s*=`)},
	{"an event handler attribute", regexp.MustCompile(`(?i)\son[a-z]+\s*=`)},
	{"a javascript: address", regexp.MustCompile(`(?i)javascript:`)},
	{"an htmx attribute that runs code", regexp.MustCompile(`(?i)\shx-on\b|\shx-on:|js:`)},
}

// externalScript is the one form of script element a page may have: a file of the origin, with no content.
var externalScript = regexp.MustCompile(`(?i)<script src="/static/[a-z0-9.-]+\.js" defer></script>`)

// TestWebTemplatesHaveNoInlineCode scans every template for code that would need an unsafe-* source in the CSP.
func TestWebTemplatesHaveNoInlineCode(t *testing.T) {
	scripts := 0
	for path, text := range webFiles(t, ".html") {
		scripts += len(externalScript.FindAllString(text, -1))
		rest := externalScript.ReplaceAllString(text, "")
		for _, c := range inline {
			if loc := c.re.FindStringIndex(rest); loc != nil {
				t.Errorf("%s: %s: %q", path, c.what, rest[loc[0]:min(loc[1]+20, len(rest))])
			}
		}
	}
	if scripts != 1 {
		t.Errorf("%d script elements, want the one of htmx in the layout", scripts)
	}
}
