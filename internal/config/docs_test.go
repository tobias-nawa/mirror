// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// docBlocks returns the toml code blocks of testdata/doc-blocks.md, a copy of the blocks in the configuration docs.
func docBlocks(t testing.TB) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "doc-blocks.md"))
	if err != nil {
		t.Fatal(err)
	}
	var blocks []string
	var cur *strings.Builder
	for _, line := range strings.SplitAfter(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		switch {
		case cur == nil && line == "```toml\n":
			cur = &strings.Builder{}
		case cur != nil && line == "```\n":
			blocks = append(blocks, cur.String())
			cur = nil
		case cur != nil:
			cur.WriteString(line)
		}
	}
	// 07-configuration.md has 1 block and config-reference.md has 9.
	if len(blocks) != 10 {
		t.Fatalf("found %d toml blocks, want 10", len(blocks))
	}
	return blocks
}

func TestDocBlocks(t *testing.T) {
	for i, b := range docBlocks(t) {
		if _, err := Parse("block.toml", []byte(b)); err != nil {
			t.Errorf("block %d:\n%v\n%s", i+1, err, b)
		}
	}
}

// path follows table names down from tb.
func path(t *testing.T, tb *Table, names ...string) *Table {
	t.Helper()
	for _, n := range names {
		next, ok, err := tb.Table(n)
		if !ok || err != nil {
			t.Fatalf("table %q under %q: %v %v", n, tb.Name(), ok, err)
		}
		tb = next
	}
	return tb
}

func text(t *testing.T, tb *Table, key string) string {
	t.Helper()
	s, ok, err := tb.Text(key)
	if !ok || err != nil {
		t.Fatalf("%s.%s: %v %v", tb.Name(), key, ok, err)
	}
	return s
}

func TestDocBlockValues(t *testing.T) {
	blocks := docBlocks(t)
	secrets := mustParse(t, blocks[0]).Root()
	if got := text(t, path(t, secrets, "oidc", "role_map"), "mirror-admins"); got != "admin" {
		t.Errorf("role_map = %q", got)
	}
	policy := mustParse(t, blocks[1]).Root()
	if got := text(t, path(t, policy, "mirrors", "npmjs", "packages", "left-pad", "policy"), "cooldown"); got != "14d" {
		t.Errorf("left-pad cooldown = %q", got)
	}
	deny, ok, err := path(t, mustParse(t, blocks[2]).Root(), "mirrors", "npmjs", "policy").Tables("deny")
	if !ok || err != nil || len(deny) != 1 || text(t, deny[0], "version") != "3.3.6" {
		t.Errorf("deny entries %d, %v %v", len(deny), ok, err)
	}
	mirrors := path(t, mustParse(t, blocks[3]).Root(), "mirrors")
	if got := mirrors.Keys(); strings.Join(got, " ") != "npmjs pypi go-proxy npm-internal" {
		t.Errorf("mirrors %v", got)
	}
	defaults := mustParse(t, blocks[9]).Root()
	if n, ok, err := defaults.Int("version"); n != 1 || !ok || err != nil {
		t.Errorf("default file version = %d, %v, %v", n, ok, err)
	}
	if err := defaults.CheckKeys("version", "storage", "database", "repository", "user", "admin", "tls", "log",
		"metrics", "host", "api", "policy", "types", "cache", "auth", "feed", "update"); err != nil {
		t.Errorf("default file tables: %v", err)
	}
}
