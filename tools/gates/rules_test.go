// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"strings"
	"testing"
)

const skill = "---\nname: demo\ndescription: Use when testing.\n---\n\nBody.\n"

func agentFiles(change map[string]string) map[string]string {
	files := map[string]string{
		"AGENTS.md":                    "# AGENTS.md\n\nSkills: `demo`.\n",
		"CLAUDE.md":                    importLine,
		"GEMINI.md":                    importLine,
		"tools/agent_files/demo.md":    skill,
		".agents/skills/demo/SKILL.md": skill,
		".claude/skills/demo/SKILL.md": skill,
		".github/skills/demo/SKILL.md": skill,
	}
	for p, content := range change {
		files[p] = content
	}
	return files
}

func TestAgents(t *testing.T) {
	runCases(t, []gateCase{
		{"clean", gateAgents, agentFiles(nil), ""},
		{"copy differs", gateAgents, agentFiles(map[string]string{".claude/skills/demo/SKILL.md": skill + "x"}), "differs from tools/agent_files/demo.md"},
		{"skill not named in AGENTS.md", gateAgents, agentFiles(map[string]string{"AGENTS.md": "# AGENTS.md\n"}), "does not name the skill `demo`"},
		{"stray skill", gateAgents, agentFiles(map[string]string{".agents/skills/other/SKILL.md": skill}), "not generated from"},
		{"pointer with text", gateAgents, agentFiles(map[string]string{"CLAUDE.md": importLine + "Also do this.\n"}), "CLAUDE.md: must contain only"},
		{"root too big", gateAgents, agentFiles(map[string]string{"AGENTS.md": strings.Repeat("x", maxRootBytes+1)}), "AGENTS.md: 16385 bytes"},
		{"skill too big", gateAgents, agentFiles(map[string]string{"tools/agent_files/demo.md": skill + strings.Repeat("x", maxSkillBytes)}), "limit 12288"},
		{"front matter", gateAgents, agentFiles(map[string]string{"tools/agent_files/demo.md": "# demo\n"}), "front matter must start with name: demo"},
		{"nested needs pointer", gateAgents, agentFiles(map[string]string{"internal/x/AGENTS.md": "# x\n"}), "internal/x/CLAUDE.md: must contain only"},
		{"nested chain too big", gateAgents, agentFiles(map[string]string{
			"AGENTS.md": strings.Repeat("x", maxRootBytes), "internal/x/AGENTS.md": strings.Repeat("x", maxRootBytes),
			"internal/x/CLAUDE.md": importLine,
		}), "together with the root AGENTS.md"},
	})
}

func TestSyncAgents(t *testing.T) {
	r := tempRepo(t, map[string]string{"AGENTS.md": "# a\n\nSkills: `demo`.\n", "CLAUDE.md": importLine, "GEMINI.md": importLine,
		"tools/agent_files/demo.md": skill})
	if err := syncAgents(r); err != nil {
		t.Fatal(err)
	}
	for _, dir := range skillDirs {
		r.files = append(r.files, dir+"/demo/SKILL.md")
	}
	expect(t, gateAgents(r), "")
}

func TestOwnerMatch(t *testing.T) {
	tests := []struct {
		pattern, path string
		want          bool
	}{
		{"*", "a/b.go", true},
		{"/.github/", ".github/workflows/x.yml", true},
		{"/.github/", "docs/.github/x", false},
		{"/CONTRIBUTING.md", "CONTRIBUTING.md", true},
		{"/CONTRIBUTING.md", "docs/CONTRIBUTING.md", false},
		{"AGENTS.md", "internal/x/AGENTS.md", true},
		{".claude/", "a/.claude/skills/x/SKILL.md", true},
		{".claude/", ".claude", false},
		{".aider*", ".aider.conf.yml", true},
		{"/docs/concepts/03-security-defaults.md", "docs/concepts/03-security-defaults.md", true},
		{"/internal/", "internal/x/AGENTS.md", true},
		{"go.mod", "tools/go.mod", true},
	}
	for _, tt := range tests {
		if got := ownerMatch(tt.pattern, tt.path); got != tt.want {
			t.Errorf("ownerMatch(%q, %q) = %v, want %v", tt.pattern, tt.path, got, tt.want)
		}
	}
}

func TestCodeowners(t *testing.T) {
	reclaim := "\nAGENTS.md " + maintainer + "\nCLAUDE.md " + maintainer + "\n"
	runCases(t, []gateCase{
		{"clean", gateCodeowners, map[string]string{codeownersFile: "* " + maintainer + "\n"}, ""},
		{"missing", gateCodeowners, map[string]string{"a.md": ""}, "missing"},
		{"folder owner takes agent files", gateCodeowners,
			map[string]string{codeownersFile: "* " + maintainer + "\n/internal/ @someone\n"},
			"internal/policy/AGENTS.md must be owned by " + maintainer + " alone, got: @someone"},
		{"reclaimed below the folder owner", gateCodeowners,
			map[string]string{codeownersFile: "* " + maintainer + "\n/internal/ @someone\n" + reclaim}, ""},
		{"second owner", gateCodeowners,
			map[string]string{codeownersFile: "* " + maintainer + " @someone\n"}, "alone, got: " + maintainer + " @someone"},
	})
}

func TestDeps(t *testing.T) {
	sha := strings.Repeat("0123456789", 4)
	hash := strings.Repeat("0123456789abcdef", 4)
	licenses := "| `example.org/mod` | MIT |\n| `actions/checkout` | MIT |\n| `example.org/tool/cmd/tool` | MIT |\n"
	files := func(change map[string]string) map[string]string {
		out := map[string]string{licensesFile: licenses}
		for p, content := range change {
			out[p] = content
		}
		return out
	}
	runCases(t, []gateCase{
		{"no licenses file", gateDeps, map[string]string{"go.mod": "module x\n"}, licensesFile + ": missing"},
		{"clean", gateDeps, files(map[string]string{
			"go.mod":                        "module x\n\ngo 1.27.5\n\nrequire example.org/mod v1.0.0\n",
			pinsFile:                        "# tools\ntool example.org/tool/cmd/tool@v1.2.3\n",
			".github/workflows/a.yml":       "    steps:\n      - uses: actions/checkout@" + sha + " # v7.0.1\n      - uses: ./local\n",
			".github/ISSUE_TEMPLATE/b.yaml": "name: Bug\n",
		}), ""},
		{"module not listed", gateDeps, files(map[string]string{
			"go.mod": "module x\n\nrequire (\n\texample.org/mod v1.0.0\n\texample.org/other v0.1.0 // indirect\n)\n",
		}), "go.mod:5: example.org/other is not listed"},
		{"tool not listed", gateDeps, files(map[string]string{pinsFile: "x example.org/x@v1.0.0\n"}), "example.org/x is not listed"},
		{"tool floating", gateDeps, files(map[string]string{pinsFile: "tool example.org/tool/cmd/tool@latest\n"}), "the form is: name module@vX.Y.Z"},
		{"action by tag", gateDeps, files(map[string]string{".github/workflows/a.yml": "      - uses: actions/checkout@v7\n"}), "not pinned by a full commit SHA"},
		{"action without version", gateDeps, files(map[string]string{".github/workflows/a.yml": "      - uses: actions/checkout@" + sha + "\n"}), "add the version as a comment"},
		{"action not listed", gateDeps, files(map[string]string{".github/workflows/a.yml": "      - uses: evil/action@" + sha + " # v1.0.0\n"}), "evil/action is not listed"},
		{"image by tag", gateDeps, files(map[string]string{".github/workflows/a.yml": "    container: ubuntu:24.04\n"}), "not pinned by @sha256 digest"},
		{"pip clean", gateDeps, files(map[string]string{
			licensesFile:             licenses + "| `piptool` | MIT |\n",
			"tools/requirements.txt": "# tools\npiptool==1.2.3 \\\n    --hash=sha256:" + hash + " \\\n    --hash=sha256:" + hash + "\n",
		}), ""},
		{"pip without hash", gateDeps, files(map[string]string{"requirements.txt": "piptool==1.2.3\n"}), "requirements.txt:1: the form is"},
		{"pip floating", gateDeps, files(map[string]string{"requirements-dev.txt": "piptool>=1.2 --hash=sha256:" + hash + "\n"}), "the form is"},
		{"pip not listed", gateDeps, files(map[string]string{"requirements.txt": "piptool==1.2.3 --hash=sha256:" + hash + "\n"}), "piptool is not listed"},
		{"docker action by tag", gateDeps, files(map[string]string{".github/workflows/a.yml": "      - uses: docker://alpine:3\n"}), "not pinned by @sha256 digest"},
	})
}

func problemsContain(t *testing.T, name string, problems []string, want string) {
	t.Helper()
	got := strings.Join(problems, "\n")
	if want == "" && got != "" {
		t.Errorf("%s: want no problem, got:\n%s", name, got)
	}
	if want != "" && !strings.Contains(got, want) {
		t.Errorf("%s: want a problem with %q, got:\n%s", name, want, got)
	}
}

func TestCheckTitle(t *testing.T) {
	tests := []struct{ title, want string }{
		{"feat(policy): block a version without a publish time (#12)", ""},
		{"feat(i18n): read translated text from xliff files (#12)", ""},
		{"fix(policy): block a version without a publish time (#12) (#40)", ""},
		{"docs: add the workflow guide", ""},
		{"ci(deps): bump the actions group with 2 updates", ""},
		{"feat(api)!: rename the token field (#7)", ""},
		{"Add things", "must be a Conventional Commit"},
		{"feature: add things (#1)", `type "feature" is not one of`},
		{"feat(kitchen): add things (#1)", `scope "kitchen" is not one of`},
		{"docs: Add the guide", "subject starts in lower case"},
		{"docs: add the guide.", "no period"},
		{"feat: add a thing", "feat changes end with the accepted issue"},
		{"docs: " + strings.Repeat("x", 64) + " (#12) (#40)", ""},
		{"docs: " + strings.Repeat("x", 65) + " (#12)", "title has 71 characters before the issue reference, limit 70"},
		{"build(deps): bump example.org/a/long/module/path/v8 from 8.30.1 to 8.31.0 in the tools group", ""},
		{"refactor(api)!: rename the token field", "end with the accepted issue"},
	}
	for _, tt := range tests {
		problemsContain(t, tt.title, checkTitle(tt.title), tt.want)
	}
}

func TestCheckBody(t *testing.T) {
	const assisted = "\nAssisted-by: Some Agent:model-1.2\n"
	ok := "Closes #3\n\nChange type: none\n\nAI use: Some Agent (model-1.2) wrote it.\n" + assisted
	tests := []struct{ name, title, body, want string }{
		{"clean with tool", "feat: add x (#3)", ok, ""},
		{"clean without tool", "docs: add x", "Change type: none\n\nAI use: none\n", ""},
		{"template comments are ignored", "docs: add x", "<!-- AI use: example\nCo-Authored-By: x -->\nChange type: none\nAI use: none\n", ""},
		{"no ai line", "docs: add x", "Change type: none\n", "exactly one line `AI use:` is required, found 0"},
		{"empty ai line", "docs: add x", "Change type: none\nAI use:\n", "`AI use:` is empty"},
		{"tool without trailer", "docs: add x", "Change type: none\nAI use: an agent wrote it\n", "ends with one line Assisted-by"},
		{"none with trailer", "docs: add x", "Change type: none\nAI use: none\n" + assisted, "contradict each other"},
		{"bad trailer", "docs: add x", "Change type: none\nAI use: agent\nAssisted-by: just a name\n", "the form is Assisted-by"},
		{"co-author", "docs: add x", "Change type: none\nAI use: none\nCo-Authored-By: A Tool\n", "is not allowed"},
		{"generated with", "docs: add x", "Change type: none\nAI use: none\nGenerated with a tool\n", "is not allowed"},
		{"no change type", "docs: add x", "AI use: none\n", "`Change type:` must be one of"},
		{"wrong change type", "docs: add x", "Change type: technique\nAI use: none\n", "`Change type:` must be one of"},
		{"feat without closes", "feat: add x (#3)", "Change type: none\nAI use: none\n", "needs a line `Closes #n`"},
	}
	for _, tt := range tests {
		problemsContain(t, tt.name, checkBody(tt.title, tt.body), tt.want)
	}
}

func TestCheckCommitMessage(t *testing.T) {
	tests := []struct{ name, msg, want string }{
		{"clean", "docs: add x\n\nBody.\n\nAssisted-by: Some Agent:model-1.2\n", ""},
		{"no trailer", "docs: add x\n", ""},
		{"git comments are ignored", "docs: add x\n# Signed-off-by: shown by git\n", ""},
		{"co-author", "docs: add x\n\nCo-authored-by: A Tool\n", "is not allowed"},
		{"sign-off", "docs: add x\n\nSigned-off-by: A Tool\n", "is not allowed"},
		{"session link", "docs: add x\n\nhttps://claude" + ".ai/code/abc\n", "is not allowed"},
		{"bad trailer", "docs: add x\n\nAssisted-by: Some Agent\n", "the form is Assisted-by"},
	}
	for _, tt := range tests {
		problemsContain(t, tt.name, checkCommitMessage(tt.msg, privateWords{}), tt.want)
	}
}
