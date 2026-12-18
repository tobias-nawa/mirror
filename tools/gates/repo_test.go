// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const header = "// Copyright the mirror contributors.\n// SPDX-License-Identifier: MIT\n\n"

// tempRepo writes the files into a temporary folder and returns a repo over them, without git.
func tempRepo(t *testing.T, files map[string]string) *repo {
	t.Helper()
	r := &repo{root: t.TempDir(), modes: map[string]string{}}
	for p, content := range files {
		full := filepath.Join(r.root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		r.files = append(r.files, p)
	}
	sort.Strings(r.files)
	return r
}

func joined(findings []finding) string {
	var parts []string
	for _, f := range findings {
		parts = append(parts, f.String())
	}
	return strings.Join(parts, "\n")
}

// expect fails unless the findings are empty (want == "") or one of them contains want.
func expect(t *testing.T, findings []finding, want string) {
	t.Helper()
	got := joined(findings)
	if want == "" && got != "" {
		t.Errorf("want no finding, got:\n%s", got)
	}
	if want != "" && !strings.Contains(got, want) {
		t.Errorf("want a finding with %q, got:\n%s", want, got)
	}
}

type gateCase struct {
	name  string
	gate  func(*repo) []finding
	files map[string]string
	want  string
}

func runCases(t *testing.T, cases []gateCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			expect(t, c.gate(tempRepo(t, c.files)), c.want)
		})
	}
}

// The inputs below are assembled from pieces so that this file passes the gates it tests.
var (
	homePath  = "/ho" + "me/alice/project"
	privateIP = "192" + ".168.1.5"
	email     = "bob" + "@" + "corp.io"
	german    = "Das ist n" + "icht gut u" + "nd es wird a" + "uch k" + "ein Test"
	conflict  = strings.Repeat("<", 7) + " HEAD"
)

func TestTextGates(t *testing.T) {
	runCases(t, []gateCase{
		{"ascii clean", gateASCII, map[string]string{"a.md": "plain text\n\tindented\n"}, ""},
		{"ascii em dash", gateASCII, map[string]string{"a.md": "a \xe2\x80\x94 b\n"}, "non-ASCII byte 0xe2"},
		{"ascii zero width", gateASCII, map[string]string{"a.md": "a\xe2\x80\x8bb\n"}, "non-ASCII"},
		{"ascii crlf", gateASCII, map[string]string{"a.md": "a\r\n"}, "CR character"},
		{"ascii control", gateASCII, map[string]string{"a.md": "a\x1bb\n"}, "control character 0x1b"},
		{"ascii skips license texts", gateASCII, map[string]string{"LICENSES/X.txt": "\xc2\xa9\n"}, ""},
		{"ascii skips test data", gateASCII, map[string]string{"x/testdata/in.txt": "\xc2\xa9\r\n"}, ""},
		{"ascii skips binary", gateASCII, map[string]string{"a.png": "\x00\xff"}, ""},
		{"english clean", gateEnglish, map[string]string{"a.md": "They die hard, and war was also in it.\n"}, ""},
		{"english german", gateEnglish, map[string]string{"a.md": german + "\n"}, "looks like German"},
		{"conflicts clean", gateConflicts, map[string]string{"a.md": "=======\ntext\n"}, ""},
		{"conflicts marker", gateConflicts, map[string]string{"a.md": conflict + "\n"}, "merge conflict marker"},
		{"private clean", gatePrivate, map[string]string{"a.md": "~/x, <repo>/y, 127.0.0.1, git@github.com, a/b@v1.2.3\n"}, ""},
		{"private home", gatePrivate, map[string]string{"a.md": "see " + homePath + "\n"}, "home path"},
		{"private ip", gatePrivate, map[string]string{"a.md": "host " + privateIP + "\n"}, "private IP address"},
		{"private email", gatePrivate, map[string]string{"a.md": "write to " + email + "\n"}, "email address"},
		{"private session", gatePrivate, map[string]string{"a.md": "session" + "_01AbCdEfGh\n"}, "session id"},
	})
}

func TestSourceGates(t *testing.T) {
	long := header + "package x\n\nfunc long() {\n" + strings.Repeat("\tprintln()\n", maxFuncLines) + "}\n"
	branchy := header + "package x\n\nfunc branchy(a int) {\n" + strings.Repeat("\tif a > 0 {\n\t}\n", maxComplexity) + "}\n"
	runCases(t, []gateCase{
		{"spdx clean", gateSPDX, map[string]string{"a.go": header + "package x\n", "README.md": "# x\n"}, ""},
		{"spdx missing go", gateSPDX, map[string]string{"a.go": "package x\n"}, "missing header"},
		{"spdx missing yaml", gateSPDX, map[string]string{".github/x.yml": "a: 1\n"}, "missing header"},
		{"spdx missing justfile", gateSPDX, map[string]string{"justfile": "default:\n"}, "missing header"},
		{"spdx too far down", gateSPDX, map[string]string{"a.sh": strings.Repeat("\n", 8) + header}, "missing header"},
		{"size clean", gateSize, map[string]string{"a.go": header + "package x\n\nfunc f() {}\n"}, ""},
		{"size long file", gateSize, map[string]string{"a.sh": strings.Repeat("x\n", maxFileLines+1)}, "501 lines, limit 500"},
		{"size long func", gateSize, map[string]string{"a.go": long}, "func long: lines 82, limit 80"},
		{"size complexity", gateSize, map[string]string{"a.go": branchy}, "func branchy: complexity 16, limit 15"},
		{"size broken go", gateSize, map[string]string{"a.go": "package"}, "does not parse"},
		{"size ignores docs", gateSize, map[string]string{"a.md": strings.Repeat("x\n", maxFileLines+1)}, ""},
		{"tree clean", gateTree, map[string]string{"a.md": "", "b/a.md": ""}, ""},
		{"tree docs folders", gateTree, map[string]string{"docs/README.md": "", "docs/concepts/a.md": "", "docs/use/b/c.md": ""}, ""},
		{"tree unknown docs folder", gateTree, map[string]string{"docs/research/a.md": ""}, "docs/research/ is not one of the documentation folders"},
		{"tree case", gateTree, map[string]string{"docs/A.md": "", "docs/a.md": ""}, "differs only in case"},
	})
}

func TestTreeSymlink(t *testing.T) {
	r := tempRepo(t, map[string]string{"a.md": "", "link.md": ""})
	r.modes["link.md"] = "120000"
	expect(t, gateTree(r), "link.md: symlink")
}

func TestLinks(t *testing.T) {
	target := "# Title\n\n## Rules that are `never` negotiable!\n\n## Twice\n\n## Twice\n"
	runCases(t, []gateCase{
		{"clean", gateLinks, map[string]string{
			"a.md":      "[b](docs/b.md) [h](docs/b.md#rules-that-are-never-negotiable) [t](docs/b.md#twice-1) [d](docs/) [x](https://example.org/x) [self](#top)\n# Top\n",
			"docs/b.md": target + "[up](../a.md#top)\n",
		}, ""},
		{"missing file", gateLinks, map[string]string{"a.md": "[b](b.md)\n"}, `link "b.md": b.md does not exist`},
		{"missing anchor", gateLinks, map[string]string{"a.md": "[b](b.md#nope)\n", "b.md": target}, "no heading #nope in b.md"},
		{"outside", gateLinks, map[string]string{"a.md": "[b](../b.md)\n"}, "leaves the repository"},
		{"code is skipped", gateLinks, map[string]string{"a.md": "`[b](b.md)`\n```\n[c](c.md)\n```\n"}, ""},
		{"only markdown", gateLinks, map[string]string{"a.txt": "[b](b.md)\n"}, ""},
	})
}

func TestRun(t *testing.T) {
	tests := []struct {
		args []string
		want int
		out  string
	}{
		{nil, exitUsage, "usage: gates"},
		{[]string{"list"}, exitOK, "codeowners"},
		{[]string{"pr-title", "feat: add a thing"}, exitFail, "(#n)"},
		{[]string{"pr-title", "docs: add a thing"}, exitOK, ""},
		{[]string{"commit-msg", "no-such-file"}, exitFail, "no-such-file"},
	}
	for _, tt := range tests {
		var stdout, stderr bytes.Buffer
		if got := run(tt.args, &stdout, &stderr); got != tt.want {
			t.Errorf("run(%q) = %d, want %d", tt.args, got, tt.want)
		}
		if all := stdout.String() + stderr.String(); !strings.Contains(all, tt.out) {
			t.Errorf("run(%q) printed %q, want it to contain %q", tt.args, all, tt.out)
		}
	}
}

// TestRepositoryPassesItsGates runs every gate on this repository, so `just test` alone already enforces them.
func TestRepositoryPassesItsGates(t *testing.T) {
	root, err := git(".", "rev-parse", "--show-toplevel")
	if err != nil {
		t.Skip("not a git checkout:", err)
	}
	r, err := loadRepo(strings.TrimSpace(root))
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range repoGates {
		if got := joined(g.run(r)); got != "" {
			t.Errorf("gate %s:\n%s", g.name, got)
		}
	}
}

// TestEveryGateIsDocumented keeps the gates and the text that agents and contributors read in step: a rule that
// exists only in code reaches nobody before the first failed check.
func TestEveryGateIsDocumented(t *testing.T) {
	root, err := git(".", "rev-parse", "--show-toplevel")
	if err != nil {
		t.Skip("not a git checkout:", err)
	}
	for _, p := range []string{"AGENTS.md", "docs/contribute/development.md"} {
		data, err := os.ReadFile(filepath.Join(strings.TrimSpace(root), filepath.FromSlash(p)))
		if err != nil {
			t.Fatal(err)
		}
		for _, g := range repoGates {
			if !strings.Contains(string(data), "`"+g.name+"`") {
				t.Errorf("%s does not name the gate `%s`", p, g.name)
			}
		}
	}
}
