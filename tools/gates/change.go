// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"fmt"
	"regexp"
	"strings"
)

// The types and scopes of CONTRIBUTING.md, "Commits and pull requests".
const (
	commitTypes  = "feat fix perf docs test refactor build ci chore revert"
	commitScopes = "policy store blob upstream feed auth audit api web config cli ecosystem installer agents tools " +
		"scripts docs ci release deps archive certs server service i18n cluster tui metrics"
	changeTypes = "bugfix protocol security dependency none"
)

var (
	titleRE     = regexp.MustCompile(`^([a-z]+)(?:\(([a-z0-9-]+)\))?(!)?: (.+)$`)
	issueRefRE  = regexp.MustCompile(`\(#\d+\)$`)
	closesRE    = regexp.MustCompile(`(?im)^(closes|fixes|resolves) #\d+\b`)
	aiUseRE     = regexp.MustCompile(`(?m)^AI use:[ \t]*(.*)$`)
	assistedRE  = regexp.MustCompile(`(?m)^Assisted-by:.*$`)
	assistedOK  = regexp.MustCompile(`^Assisted-by: [^:\n]+:[A-Za-z0-9._-]+$`)
	changeRE    = regexp.MustCompile(`(?m)^Change type:[ \t]*([a-z]*)`)
	commentRE   = regexp.MustCompile(`(?s)<!--.*?-->`)
	forbiddenRE = regexp.MustCompile(`(?im)^(co-authored-by|signed-off-by):|generated with|claude\.ai/code|session_[0-9A-Za-z]{8,}`)
)

func oneOf(list, word string) bool {
	for _, w := range strings.Fields(list) {
		if w == word {
			return true
		}
	}
	return false
}

// needsIssue reports whether a change of this type must name its accepted issue.
func needsIssue(typ string, breaking bool) bool {
	return breaking || typ == "feat" || typ == "fix" || typ == "perf"
}

// maxTitle is the length of a title without its issue reference. docs/contribute/style.md sets the number; a longer
// title is cut off in commit lists. Titles with the scope deps are written by the update tool and carry a module
// path and two versions, so the limit does not apply to them.
const maxTitle = 70

var issueRefsRE = regexp.MustCompile(`( \(#\d+\))+$`)

// checkTitle validates a pull request title, which becomes the squash commit on main.
func checkTitle(title string) []string {
	m := titleRE.FindStringSubmatch(title)
	if m == nil {
		return []string{"title must be a Conventional Commit: type(scope): subject (#n)"}
	}
	typ, scope, breaking, subject := m[1], m[2], m[3] == "!", m[4]
	var out []string
	if !oneOf(commitTypes, typ) {
		out = append(out, fmt.Sprintf("type %q is not one of: %s", typ, commitTypes))
	}
	if scope != "" && !oneOf(commitScopes, scope) {
		out = append(out, fmt.Sprintf("scope %q is not one of: %s", scope, commitScopes))
	}
	if first := subject[0]; first >= 'A' && first <= 'Z' {
		out = append(out, "subject starts in lower case")
	}
	// GitHub appends " (#pr)" on squash; the issue reference is the one before it.
	text := strings.TrimSpace(issueRefsRE.ReplaceAllString(subject, ""))
	if strings.HasSuffix(text, ".") {
		out = append(out, "subject has no period at the end")
	}
	if n := len(strings.TrimSpace(issueRefsRE.ReplaceAllString(title, ""))); n > maxTitle && scope != "deps" {
		out = append(out, fmt.Sprintf("title has %d characters before the issue reference, limit %d", n, maxTitle))
	}
	if needsIssue(typ, breaking) && !issueRefRE.MatchString(subject) {
		out = append(out, fmt.Sprintf("%s changes end with the accepted issue: (#n)", typ))
	}
	return out
}

// checkProvenance holds the rules shared by commit messages and pull request texts: a tool is named in an
// Assisted-by line and nowhere else.
func checkProvenance(text string) []string {
	var out []string
	if m := forbiddenRE.FindString(text); m != "" {
		out = append(out, fmt.Sprintf("%q is not allowed: name a tool only as Assisted-by: <agent>:<model>", m))
	}
	for _, line := range assistedRE.FindAllString(text, -1) {
		if !assistedOK.MatchString(strings.TrimRight(line, " \t\r")) {
			out = append(out, fmt.Sprintf("%q: the form is Assisted-by: <agent>:<model>", line))
		}
	}
	return out
}

// checkBody validates a pull request text against the template. The squash merge copies it into the commit.
func checkBody(title, body string) []string {
	body = commentRE.ReplaceAllString(body, "")
	out := checkProvenance(body)
	uses := aiUseRE.FindAllStringSubmatch(body, -1)
	switch {
	case len(uses) != 1:
		out = append(out, fmt.Sprintf("exactly one line `AI use:` is required, found %d", len(uses)))
	case strings.TrimSpace(uses[0][1]) == "":
		out = append(out, "`AI use:` is empty: write none, or the agent, the model, and what it did")
	default:
		out = append(out, checkAIUse(strings.TrimSpace(uses[0][1]), assistedRE.MatchString(body))...)
	}
	if m := changeRE.FindStringSubmatch(body); m == nil || !oneOf(changeTypes, m[1]) {
		out = append(out, "`Change type:` must be one of: "+changeTypes)
	}
	if m := titleRE.FindStringSubmatch(title); m != nil && needsIssue(m[1], m[3] == "!") && !closesRE.MatchString(body) {
		out = append(out, "the text needs a line `Closes #n` with the accepted issue")
	}
	return out
}

func checkAIUse(value string, hasAssisted bool) []string {
	none := strings.EqualFold(value, "none")
	if none && hasAssisted {
		return []string{"`AI use: none` and an Assisted-by line contradict each other"}
	}
	if !none && !hasAssisted {
		return []string{"`AI use:` names a tool, so the text ends with one line Assisted-by: <agent>:<model> per agent"}
	}
	return nil
}

// checkCommitMessage validates one commit message. Git comment lines are ignored, as git drops them.
func checkCommitMessage(msg string, words privateWords) []string {
	var kept []string
	for _, line := range strings.Split(msg, "\n") {
		if !strings.HasPrefix(line, "#") {
			kept = append(kept, line)
		}
	}
	text := strings.Join(kept, "\n")
	out := checkProvenance(text)
	if n := words.match(text); n > 0 {
		out = append(out, privateWordMsg(n))
	}
	return out
}
