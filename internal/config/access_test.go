// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

const accessDoc = `version = 1

[policy]
cooldown = "3d"
dry_run = false
reason = 3
deny = ["a", "b"]

[mirrors.npmjs.packages."left-pad".policy]
cooldown = "14d"

[[exemptions]]
mirror = "pypi"

[[exemptions]]
mirror = "npmjs"
`

func TestAccessors(t *testing.T) {
	d := mustParse(t, accessDoc)
	root := d.Root()
	policy, _, _ := root.Table("policy")
	entries, _, _ := root.Tables("exemptions")
	cases := []struct {
		name      string
		got, want any
	}{
		{"document name", d.Name(), "f.toml"},
		{"root name and position", root.Name() + fmt.Sprint(root.Pos()), "{1 1}"},
		{"root keys in file order", root.Keys(), []string{"version", "policy", "mirrors", "exemptions"}},
		{"integer", get(root.Int("version")), "1 true <nil>"},
		{"table", policy.Name() + fmt.Sprint(policy.Pos()), "policy{3 1}"},
		{"string", get(policy.Text("cooldown")), "3d true <nil>"},
		{"boolean", get(policy.Bool("dry_run")), "false true <nil>"},
		{"list", get(policy.List("deny")), "[a b] true <nil>"},
		{"has a key", policy.Has("reason"), true},
		{"has no key", policy.Has("missing"), false},
		{"list of tables", len(entries), 2},
		{"entry position", entries[1].Pos(), Pos{15, 1}},
		{"entry value", get(entries[1].Text("mirror")), "npmjs true <nil>"},
	}
	for _, c := range cases {
		if !reflect.DeepEqual(c.got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, c.got, c.want)
		}
	}
	list, _, _ := policy.List("deny")
	list[0] = "changed"
	if again, _, _ := policy.List("deny"); again[0] != "a" {
		t.Error("List returns the stored slice")
	}
}

// get prints the three results of an accessor.
func get[T any](v T, ok bool, err error) string { return fmt.Sprint(v, " ", ok, " ", err) }

func TestAccessorMissingKey(t *testing.T) {
	root := mustParse(t, accessDoc).Root()
	for _, got := range []string{
		get(root.Text("missing")), get(root.Int("missing")), get(root.Bool("missing")), get(root.List("missing")),
		get(root.Table("missing")), get(root.Tables("missing")),
	} {
		if !strings.HasSuffix(got, " false <nil>") {
			t.Errorf("missing key: %s", got)
		}
	}
}

func TestAccessorWrongType(t *testing.T) {
	root := mustParse(t, accessDoc).Root()
	policy, _, _ := root.Table("policy")
	cases := []struct {
		name string
		get  func() (bool, error)
		want string
	}{
		{"integer for a string", func() (bool, error) { _, ok, err := policy.Text("reason"); return ok, err },
			"f.toml:6:10: policy.reason is an integer and must be a string. Write it in quotes."},
		{"string for an integer", func() (bool, error) { _, ok, err := policy.Int("cooldown"); return ok, err },
			"f.toml:4:12: policy.cooldown is a string and must be an integer. Write a whole number without quotes."},
		{"string for a boolean", func() (bool, error) { _, ok, err := policy.Bool("cooldown"); return ok, err },
			"f.toml:4:12: policy.cooldown is a string and must be a boolean. Write true or false without quotes."},
		{"boolean for a list", func() (bool, error) { _, ok, err := policy.List("dry_run"); return ok, err },
			"f.toml:5:11: policy.dry_run is a boolean and must be a list of strings. Write strings in square brackets."},
		{"list for a table", func() (bool, error) { _, ok, err := policy.Table("deny"); return ok, err },
			"f.toml:7:8: policy.deny is a list of strings and must be a table. Write it as a [table] header."},
		{"table for a list of tables", func() (bool, error) { _, ok, err := root.Tables("policy"); return ok, err },
			"f.toml:3:1: policy is a table and must be a list of tables. Write each entry under a [[list]] header."},
		{"list of tables for a table", func() (bool, error) { _, ok, err := root.Table("exemptions"); return ok, err },
			"f.toml:12:1: exemptions is a list of tables and must be a table. Write it as a [table] header."},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ok, err := c.get()
			if !ok || err == nil || err.Error() != c.want {
				t.Errorf("got %v, %v\nwant %s", ok, err, c.want)
			}
		})
	}
}

func TestCheckKeys(t *testing.T) {
	d := mustParse(t, "verison = 1\n[policy]\ncooldwon = \"7d\"\nCooldown = \"0\"\ncooldown = \"7d\"\n[[exemptions]]\nx = 1")
	root := d.Root()
	policy, _, _ := root.Table("policy")
	entries, _, _ := root.Tables("exemptions")
	cases := []struct {
		name  string
		table *Table
		keys  []string
		want  string
	}{
		{"top level", root, []string{"version", "policy", "exemptions"},
			"f.toml:1:1: unknown key `verison` at the top level. Fix the key and start again."},
		{"misspelled and in another case", policy, []string{"cooldown"},
			"f.toml:3:1: unknown key `cooldwon` in [policy]. Fix the key and start again.\n" +
				"f.toml:4:1: unknown key `Cooldown` in [policy]. Keys are matched exactly. Write cooldown."},
		{"list entry", entries[0], []string{"mirror"}, "f.toml:7:1: unknown key `x` in [[exemptions]]. Fix the key and start again."},
		{"table named only by a deeper header", mustParse(t, "[mirrors.a]").Root(), nil,
			"f.toml:1:1: unknown key `mirrors` at the top level. Fix the key and start again."},
		{"all known", policy, []string{"cooldwon", "Cooldown", "cooldown"}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := c.table.CheckKeys(c.keys...)
			got := ""
			if err != nil {
				got = err.Error()
			}
			if got != c.want {
				t.Errorf("got\n%s\nwant\n%s", got, c.want)
			}
		})
	}
}

func TestErrorf(t *testing.T) {
	d := mustParse(t, "[mirrors.\"a b\"]\ntype = \"npm\"\n")
	mirrors, _, _ := d.Root().Table("mirrors")
	m, _, _ := mirrors.Table("a b")
	if m.Name() != "mirrors.\"a b\"" {
		t.Errorf("name %q", m.Name())
	}
	if got := m.Errorf("type", "%s is not a package type.", "npm").Error(); got != "f.toml:2:8: npm is not a package type." {
		t.Errorf("at the value: %s", got)
	}
	if got := m.Errorf("upstream", "upstream is not set.").Error(); got != "f.toml:1:1: upstream is not set." {
		t.Errorf("at the header: %s", got)
	}
}
