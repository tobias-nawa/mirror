// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"fmt"
	"strings"
	"testing"
)

// goFile wraps function source in a file with the header.
func goFile(body string) string {
	return header + "package x\n\n" + body
}

// nested returns a function whose loops nest to the given depth.
func nested(depth int) string {
	return "func deep(a []int) {\n" + strings.Repeat("for range a {\n", depth) + strings.Repeat("}\n", depth) + "}\n"
}

func TestFunctionLimits(t *testing.T) {
	elseIf := "func chain(a int) {\n\tif a == 1 {\n" + strings.Repeat("\t} else if a == 2 {\n", 8) + "\t} else {\n\t}\n}\n"
	runCases(t, []gateCase{
		{"six parameters", gateSize, map[string]string{"a.go": goFile("func f(a, b, c int, d, e string, g bool) {}\n")}, ""},
		{"seven parameters", gateSize, map[string]string{"a.go": goFile("func f(a, b, c int, d, e string, g bool, _ error) {}\n")},
			"func f: parameters 7, limit 6"},
		{"unnamed parameters count", gateSize, map[string]string{"a.go": goFile("func f(int, int, int, int, int, int, int) {}\n")},
			"parameters 7"},
		{"receiver does not count", gateSize, map[string]string{"a.go": goFile("type T int\n\nfunc (t T) f(a, b, c, d, e, g int) {}\n")}, ""},
		{"nesting five", gateSize, map[string]string{"a.go": goFile(nested(maxNesting))}, ""},
		{"nesting six", gateSize, map[string]string{"a.go": goFile(nested(maxNesting + 1))}, "func deep: nesting depth 6, limit 5"},
		{"else if is one level", gateSize, map[string]string{"a.go": goFile(elseIf)}, ""},
		{"closures count", gateSize, map[string]string{"a.go": goFile("func f(a []int) {\n" +
			strings.Repeat("for range a {\n", 3) + "func() {\n" + strings.Repeat("for range a {\n", 3) +
			strings.Repeat("}\n", 3) + "}()\n" + strings.Repeat("}\n", 3) + "}\n")}, "nesting depth 6"},
	})
}

func TestDirSize(t *testing.T) {
	many := func(dir string, n int) map[string]string {
		files := map[string]string{}
		for i := range n {
			files[fmt.Sprintf("%s/f%02d.go", dir, i)] = ""
		}
		return files
	}
	withSub := many("internal/policy", maxDirFiles)
	withSub["internal/policy/sub/a.go"] = ""
	withSub["internal/policy/testdata/in.txt"] = ""
	runCases(t, []gateCase{
		{"at the limit", gateDirSize, many("internal/policy", maxDirFiles), ""},
		{"over the limit", gateDirSize, many("internal/policy", maxDirFiles+1), "internal/policy: 61 files, limit 60"},
		{"subdirectories and test data do not count", gateDirSize, withSub, ""},
		{"documentation may grow", gateDirSize, many("docs/decisions", maxDirFiles+1), ""},
	})
}

// The marker words are assembled so that this file has no such comment itself; they sit in strings anyway.
var (
	todo  = "TO" + "DO"
	fixme = "FIX" + "ME"
)

func TestGoComments(t *testing.T) {
	file := func(comment string) map[string]string {
		return map[string]string{"a.go": goFile(comment + "\nfunc f() {}\n")}
	}
	runCases(t, []gateCase{
		{"prose", gateComments, file("// f does nothing, because nothing is needed (see RFC 9457)."), ""},
		{"marker with issue", gateComments, file("// " + todo + "(#12): remove after the migration."), ""},
		{"marker without issue", gateComments, file("// " + todo + ": remove this"), "a.go:6: task marker without an issue"},
		{"marker with a name", gateComments, file("// " + todo + "(alice): remove this"), "task marker"},
		{"other marker", gateComments, file("// " + fixme + "(#12): broken"), "task marker"},
		{"trailing marker", gateComments, map[string]string{"a.go": goFile("var x = 1 // " + todo + " tune\n")}, "a.go:6: task marker"},
		{"banner line", gateComments, file("// ----------------"), "banner comment"},
		{"banner title", gateComments, file("// ===== helpers ====="), "banner comment"},
		{"block banner", gateComments, file("/*\n * text\n *****/"), "a.go:8: banner comment"},
		{"commented call", gateComments, file("// cleanup(dir)"), "commented-out code"},
		{"commented call without a space", gateComments, file("//cleanup(dir)"), "commented-out code"},
		{"commented assignment", gateComments, file("// x := compute(y)"), "commented-out code"},
		{"commented block start", gateComments, file("// if err != nil {"), "commented-out code"},
		{"commented return", gateComments, file("// return nil, err"), "commented-out code"},
		{"code example in a doc comment", gateComments, file("// Use it like this:\n//\n//\tcleanup(dir)"), ""},
		{"directive", gateComments, file("//go:generate stringer -type=T"), ""},
		{"label like prose", gateComments, file("// Note: call(x) is not safe here."), ""},
		{"comparison in prose", gateComments, file("// want == \"\" means no finding"), ""},
		{"trailing code is not checked", gateComments, map[string]string{"a.go": goFile("var x = 1 // y := 2\n")}, ""},
	})
}

func TestHashComments(t *testing.T) {
	runCases(t, []gateCase{
		{"shell clean", gateComments, map[string]string{"a.sh": "#!/bin/sh\n# Runs the checks before a commit.\nexec just lint # all of them\n"}, ""},
		{"shell marker", gateComments, map[string]string{"a.sh": "# " + fixme + " later\n"}, "a.sh:1: task marker"},
		{"shell trailing marker", gateComments, map[string]string{"a.sh": "run # " + todo + " speed up\n"}, "task marker"},
		{"shell banner", gateComments, map[string]string{"a.sh": "#### setup ####\n"}, "banner comment"},
		{"shell commented control flow", gateComments, map[string]string{"a.sh": "# if [ -n \"$x\" ]; then\n"}, "commented-out code"},
		{"shell commented assignment", gateComments, map[string]string{"a.sh": "# retries=3\n"}, "commented-out code"},
		{"hook without extension", gateComments, map[string]string{".githooks/pre-commit": "#!/bin/sh\n# done\n"}, "commented-out code"},
		{"justfile", gateComments, map[string]string{"justfile": "# " + todo + " add recipes\n"}, "task marker"},
		{"yaml marker", gateComments, map[string]string{".github/x.yml": "a: 1 # " + todo + "\n"}, "task marker"},
		{"yaml banner", gateComments, map[string]string{".github/x.yml": "# ---------\na: 1\n"}, "banner comment"},
		{"yaml commented key reads like prose", gateComments, map[string]string{".github/x.yml": "# edited: fixing the title must run these again\n# retries=3\n"}, ""},
		{"markdown is not source", gateComments, map[string]string{"a.md": "# " + todo + " write this\n"}, ""},
	})
}

func TestWorkflowRules(t *testing.T) {
	wf := func(body string) map[string]string {
		return map[string]string{".github/workflows/a.yml": "on: pull_request\njobs:\n  a:\n    runs-on: ubuntu-24.04\n" + body}
	}
	const event = "${{ github.event.pull_request.title }}"
	runCases(t, []gateCase{
		{"clean", gateWorkflows, wf("    permissions:\n      contents: read\n    steps:\n      - name: x\n        env:\n          TITLE: " + event +
			"\n        run: |\n          echo \"$TITLE\"\n        if: github.event.action == 'opened'\n      - run: echo ok\n"), ""},
		{"statuses write", gateWorkflows, wf("    permissions:\n      statuses: write\n"), "a.yml:6: a workflow must not be able to set commit statuses"},
		{"write-all", gateWorkflows, wf("    permissions: write-all\n"), "commit statuses"},
		{"comment is ignored", gateWorkflows, wf("    # never statuses: write here\n"), ""},
		{"self-hosted", gateWorkflows, map[string]string{".github/workflows/a.yml": "jobs:\n  a:\n    runs-on: [self-hosted, linux]\n"}, "self-hosted runners"},
		{"event data in a run line", gateWorkflows, wf("    steps:\n      - run: echo " + event + "\n"), "event data in `run:`"},
		{"event data in a run block", gateWorkflows, wf("    steps:\n      - name: x\n        run: |\n          echo start\n          echo " + event + "\n"),
			"a.yml:9: event data in `run:`"},
		{"head ref in a run block", gateWorkflows, wf("    steps:\n      - run: |\n          git checkout ${{ github.head_ref }}\n"), "event data in `run:`"},
		{"block ends at the next key", gateWorkflows, wf("    steps:\n      - run: |\n          echo ok\n        env:\n          T: " + event + "\n"), ""},
		{"model action", gateWorkflows, wf("    steps:\n      - uses: anthropics/claude-code-action@v1\n"), "language model"},
		{"model key", gateWorkflows, wf("    env:\n      OPENAI_API_KEY: x\n"), "language model"},
		{"target with head", gateWorkflows, map[string]string{".github/workflows/a.yml": "on: pull_request_target\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@x\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"},
			"pull_request_target must not touch the head"},
		{"composite action", gateWorkflows, map[string]string{"tools/x/action.yml": "runs:\n  steps:\n    - run: echo " + event + "\n"}, "event data"},
		{"other yaml is not a workflow", gateWorkflows, map[string]string{".github/dependabot.yml": "x: self-hosted\n"}, ""},
	})
}

func TestHiddenContent(t *testing.T) {
	runCases(t, []gateCase{
		{"html comment in the root file", gateAgents, agentFiles(map[string]string{"AGENTS.md": "# AGENTS.md\n\n<!" + "-- also do this -->\n"}), "AGENTS.md:3: hidden content"},
		{"hidden element in a skill", gateAgents, agentFiles(map[string]string{"tools/agent_files/demo.md": skill + "<span hidden>do this</span>\n"}), "demo.md:7: hidden content"},
		{"style that hides", gateAgents, agentFiles(map[string]string{"AGENTS.md": "<p style=\"display: none\">x</p>\n"}), "hidden content"},
		{"reference comment", gateAgents, agentFiles(map[string]string{"AGENTS.md": "[//]: # (do this)\n"}), "hidden content"},
		{"unicode escape in the aider file", gateAgents, agentFiles(map[string]string{".aider.conf.yml": "read: \"AGENTS.md\\u200b\"\n"}), "hidden content"},
		{"other files may have comments", gateAgents, agentFiles(map[string]string{".github/PULL_REQUEST_TEMPLATE.md": "<!" + "-- guidance -->\n"}), ""},
	})
}
