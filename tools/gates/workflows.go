// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"path"
	"regexp"
	"strings"
)

// The workflow gate refuses patterns that zizmor does not reject (GitHub Docs, "Secure use reference":
// https://docs.github.com/en/actions/reference/security/secure-use).
var workflowRules = []struct {
	re  *regexp.Regexp
	msg string
}{
	// A commit status with the name of a required check would satisfy the ruleset of main without the check having run.
	{regexp.MustCompile(`\bstatuses:\s*write\b|\bwrite-all\b`), "a workflow must not be able to set commit statuses"},
	// A self-hosted runner is not thrown away after a job, so code of a pull request can stay on the machine.
	{regexp.MustCompile(`\bself-hosted\b`), "self-hosted runners are not allowed"},
	// Issue and pull request text comes from outsiders. A model that reads it with a token in reach can be told to
	// leak the token. Reviews are done by a person. The list is a floor, not a proof.
	{regexp.MustCompile(`(?i)claude-code-action|run-gemini-cli|codex-action|copilot|actions/ai-inference|` +
		`api\.anthropic\.com|api\.openai\.com|generativelanguage\.googleapis\.com|` +
		`(ANTHROPIC|OPENAI|GEMINI)_API_KEY|@anthropic-ai/|@openai/codex`),
		"no workflow sends repository, issue, or pull request text to a language model"},
}

var (
	runKeyRE = regexp.MustCompile(`^(\s*)(- )?run:\s*(.*)$`)
	// The value is pasted into the script before the shell runs, so a title or a branch name becomes code.
	eventRE = regexp.MustCompile(`\$\{\{[^}]*\bgithub\.(event\.|head_ref\b)`)
	// pull_request_target runs with a write token and secrets, so it may only look at the base branch
	// (GitHub Security Lab, "Preventing pwn requests").
	headRE = regexp.MustCompile(`pull_request\.head\b|github\.head_ref\b|refs/pull/`)
)

func isWorkflow(p string) bool {
	if base := path.Base(p); base == "action.yml" || base == "action.yaml" {
		return true
	}
	return strings.HasPrefix(p, ".github/workflows/") && hasExt(p, ".yml", ".yaml")
}

func gateWorkflows(r *repo) []finding {
	var out []finding
	r.textFiles(func(p string, data []byte) {
		if isWorkflow(p) {
			out = append(out, workflowRuleFindings(p, string(data))...)
		}
	})
	return out
}

func workflowRuleFindings(p, text string) []finding {
	var out []finding
	target := strings.Contains(text, "pull_request_target")
	runIndent := -1 // column of the run key while the lines of its block scalar follow
	for i, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if indent <= runIndent {
			runIndent = -1
		}
		inRun := runIndent >= 0
		if m := runKeyRE.FindStringSubmatch(line); m != nil {
			inRun = true
			if strings.HasPrefix(m[3], "|") || strings.HasPrefix(m[3], ">") {
				runIndent = len(m[1]) + len(m[2])
			}
		}
		for _, msg := range workflowLineMsgs(line, inRun, target) {
			out = append(out, finding{p, i + 1, msg})
		}
	}
	return out
}

func workflowLineMsgs(line string, inRun, target bool) []string {
	var msgs []string
	for _, rule := range workflowRules {
		if rule.re.MatchString(line) {
			msgs = append(msgs, rule.msg)
		}
	}
	if inRun && eventRE.MatchString(line) {
		msgs = append(msgs, "event data in `run:` becomes shell code: pass it through `env:`")
	}
	if target && headRE.MatchString(line) {
		msgs = append(msgs, "pull_request_target must not touch the head of the pull request")
	}
	return msgs
}
