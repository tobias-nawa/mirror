// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Agents look for skills in different folders. Each skill is written once in skillSource and copied to all of them.
const (
	skillSource = "tools/agent_files"
	importLine  = "@AGENTS.md\n"
)

var skillDirs = []string{".agents/skills", ".claude/skills", ".github/skills"}

// Byte budgets: several agents cut instruction files off without a warning above these sizes.
const (
	maxRootBytes  = 16 * 1024
	maxChainBytes = 28 * 1024
	maxSkillBytes = 12 * 1024
)

// skillNames lists the skills by their source file.
func (r *repo) skillNames() []string {
	var names []string
	for _, p := range r.files {
		if path.Dir(p) == skillSource && hasExt(p, ".md") {
			names = append(names, strings.TrimSuffix(path.Base(p), ".md"))
		}
	}
	return names
}

// gateAgents keeps the agent instruction files in sync and within their size budgets.
func gateAgents(r *repo) []finding {
	var out []finding
	names := r.skillNames()
	known := map[string]bool{}
	for _, name := range names {
		known[name] = true
		out = append(out, r.checkSkill(name)...)
	}
	for _, p := range r.files {
		for _, dir := range skillDirs {
			if !strings.HasPrefix(p, dir+"/") {
				continue
			}
			rest := strings.TrimPrefix(p, dir+"/")
			if name, file, ok := strings.Cut(rest, "/"); !ok || file != "SKILL.md" || !known[name] {
				out = append(out, finding{p, 0, "not generated from " + skillSource + ": remove it or add the source"})
			}
		}
	}
	return append(out, r.checkInstructionFiles()...)
}

func (r *repo) checkSkill(name string) []finding {
	src := skillSource + "/" + name + ".md"
	data, err := r.read(src)
	if err != nil {
		return []finding{{src, 0, err.Error()}}
	}
	var out []finding
	if len(data) > maxSkillBytes {
		out = append(out, finding{src, 0, fmt.Sprintf("%d bytes, limit %d", len(data), maxSkillBytes)})
	}
	head := strings.Join(firstLines(string(data), 4), "\n")
	if !strings.HasPrefix(head, "---\nname: "+name+"\n") || !strings.Contains(head, "\ndescription: ") {
		out = append(out, finding{src, 1, "front matter must start with name: " + name + " and a description"})
	}
	for _, dir := range skillDirs {
		dst := dir + "/" + name + "/SKILL.md"
		if copyData, err := r.read(dst); err != nil || !bytes.Equal(copyData, data) {
			out = append(out, finding{dst, 0, "differs from " + src + ": run `just agents`"})
		}
	}
	return out
}

// checkInstructionFiles checks the pointer files and the size of AGENTS.md alone and with each nested AGENTS.md.
func (r *repo) checkInstructionFiles() []finding {
	if !r.has("AGENTS.md") {
		return []finding{{"AGENTS.md", 0, "missing"}}
	}
	var out []finding
	root, _ := r.read("AGENTS.md")
	if len(root) > maxRootBytes {
		out = append(out, finding{"AGENTS.md", 0, fmt.Sprintf("%d bytes, limit %d", len(root), maxRootBytes)})
	}
	for _, pointer := range []string{"CLAUDE.md", "GEMINI.md"} {
		out = append(out, r.checkPointer(pointer)...)
	}
	for _, p := range r.files {
		if path.Base(p) != "AGENTS.md" || p == "AGENTS.md" {
			continue
		}
		nested, _ := r.read(p)
		if n := len(root) + len(nested); n > maxChainBytes {
			out = append(out, finding{p, 0, fmt.Sprintf("%d bytes together with the root AGENTS.md, limit %d", n, maxChainBytes)})
		}
		out = append(out, r.checkPointer(path.Dir(p)+"/CLAUDE.md")...)
	}
	return out
}

func (r *repo) checkPointer(p string) []finding {
	data, err := r.read(p)
	if err != nil || string(data) != importLine {
		return []finding{{p, 0, "must contain only the line @AGENTS.md"}}
	}
	return nil
}

// syncAgents writes the skill copies. It is the fix for what gateAgents reports about them.
func syncAgents(r *repo) error {
	for _, name := range r.skillNames() {
		data, err := r.read(skillSource + "/" + name + ".md")
		if err != nil {
			return err
		}
		for _, dir := range skillDirs {
			dst := filepath.Join(r.root, filepath.FromSlash(dir), name, "SKILL.md")
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(dst, data, 0o644); err != nil {
				return err
			}
		}
	}
	return nil
}
