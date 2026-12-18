// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"path"
	"strings"
)

const (
	codeownersFile = ".github/CODEOWNERS"
	maintainer     = "@tobias-nawa"
)

// protectedProbes are example paths that must resolve to the maintainer alone: everything that steers an agent or
// runs on the machine of whoever checks a change out. The probes with a folder in front prove that a folder owner
// added later cannot take these files.
var protectedProbes = []string{
	"AGENTS.md",
	"CLAUDE.md",
	"GEMINI.md",
	"internal/policy/AGENTS.md",
	"internal/policy/CLAUDE.md",
	".claude/skills/x/SKILL.md",
	".agents/skills/x/SKILL.md",
	".github/skills/x/SKILL.md",
	".github/workflows/check.yml",
	".github/CODEOWNERS",
	".githooks/pre-commit",
	"tools/gates/main.go",
	"tools/pins.txt",
	"tools/requirements.txt",
	"tools/agent_files/x.md",
	"scripts/github-setup.sh",
	"justfile",
	"go.mod",
	"go.sum",
	"api/openapi.yaml",
	"SECURITY.md",
	"CONTRIBUTING.md",
	"docs/decisions/0001-x.md",
	"docs/concepts/03-security-defaults.md",
}

type ownerRule struct {
	pattern string
	owners  []string
}

func parseCodeowners(text string) []ownerRule {
	var rules []ownerRule
	for _, line := range strings.Split(text, "\n") {
		line, _, _ = strings.Cut(line, "#")
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			rules = append(rules, ownerRule{fields[0], fields[1:]})
		}
	}
	return rules
}

// ownerMatch implements the subset of the CODEOWNERS pattern rules this repository uses: a leading slash anchors at
// the root, a trailing slash matches a folder and everything below it, and a pattern without a slash matches a file
// or folder name at any depth.
func ownerMatch(pattern, p string) bool {
	if pattern == "*" {
		return true
	}
	anchored := strings.HasPrefix(pattern, "/")
	pattern = strings.TrimPrefix(pattern, "/")
	dir := strings.HasSuffix(pattern, "/")
	pattern = strings.TrimSuffix(pattern, "/")
	segments := strings.Split(p, "/")
	if anchored || strings.Contains(pattern, "/") {
		want := strings.Split(pattern, "/")
		if len(segments) < len(want) || (!dir && len(segments) != len(want)) {
			return false
		}
		for i, w := range want {
			if ok, _ := path.Match(w, segments[i]); !ok {
				return false
			}
		}
		return true
	}
	last := len(segments) - 1
	for i, s := range segments {
		if ok, _ := path.Match(pattern, s); ok && (i < last || !dir) {
			return true
		}
	}
	return false
}

// ownersOf returns the owners of the last matching rule, as GitHub does.
func ownersOf(rules []ownerRule, p string) []string {
	var owners []string
	for _, rule := range rules {
		if ownerMatch(rule.pattern, p) {
			owners = rule.owners
		}
	}
	return owners
}

// gateCodeowners fails when a protected path is not owned by the maintainer alone.
func gateCodeowners(r *repo) []finding {
	data, err := r.read(codeownersFile)
	if err != nil {
		return []finding{{codeownersFile, 0, "missing"}}
	}
	rules := parseCodeowners(string(data))
	var out []finding
	for _, probe := range protectedProbes {
		owners := ownersOf(rules, probe)
		if len(owners) != 1 || owners[0] != maintainer {
			out = append(out, finding{codeownersFile, 0,
				probe + " must be owned by " + maintainer + " alone, got: " + strings.Join(owners, " ")})
		}
	}
	return out
}
