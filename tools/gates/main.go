// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Command gates checks the rules of AGENTS.md that a program can check. It uses only the standard library.
//
//	go run ./tools/gates all                  every repository gate
//	go run ./tools/gates <gate>               one gate; `list` prints the names
//	go run ./tools/gates agents-sync          write the skill copies
//	go run ./tools/gates pr-title [title]     title from the argument or $PR_TITLE
//	go run ./tools/gates pr-text [file]       text from the file or $PR_BODY, title from $PR_TITLE
//	go run ./tools/gates commit-msg <file>    one commit message (git hook)
//	go run ./tools/gates commits <range>      every commit message of a range such as origin/main..HEAD
//	go run ./tools/gates issue-form <file>    compare an issue text with the issue forms
//	go run ./tools/gates coverage <profile> [base]  coverage floor, and changed lines against a base ref
//	go run ./tools/gates tool <name> [args]   run a tool pinned in tools/pins.txt
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
)

type gate struct {
	name string
	doc  string
	run  func(*repo) []finding
}

var repoGates = []gate{
	{"ascii", "printable ASCII and LF only: no em dashes, hidden characters, or CRLF", gateASCII},
	{"english", "no German text", gateEnglish},
	{"conflicts", "no merge conflict markers", gateConflicts},
	{"private", "no home paths, private IP addresses, email addresses, session ids, or local private words", gatePrivate},
	{"spdx", "copyright and license header in every source file", gateSPDX},
	{"size", "file 500 lines; function 80 lines, complexity 15, 6 parameters, nesting depth 5", gateSize},
	{"dirsize", "at most 60 files in a source directory", gateDirSize},
	{"comments", "TODO(#n) only, no banner comments, no commented-out code", gateComments},
	{"tree", "no symlinks, no paths that differ only in case, only known folders under docs/", gateTree},
	{"binary", "no executables, object files, or archives, and no file over 4 MiB", gateBinary},
	{"prose", "Markdown without marketing words, filler phrases, UK spellings, or a space before %", gateProse},
	{"links", "relative Markdown links and anchors resolve", gateLinks},
	{"agents", "skill copies in sync, pointer files, size budgets, no hidden content", gateAgents},
	{"workflows", "no status writes, self-hosted runners, event data in run, or language models", gateWorkflows},
	{"codeowners", "agent, CI, and tool files stay with the maintainer", gateCodeowners},
	{"deps", "dependencies pinned and listed with their license", gateDeps},
}

const (
	exitOK      = 0
	exitFail    = 1
	exitUsage   = 2
	usageErrMsg = "usage: gates all | list | <gate> | agents-sync | pr-title | pr-text | commit-msg | commits | issue-form | coverage | tool"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, usageErrMsg)
		return exitUsage
	}
	if args[0] == "list" {
		for _, g := range repoGates {
			fmt.Fprintf(stdout, "%-11s %s\n", g.name, g.doc)
		}
		return exitOK
	}
	if problems, handled := inputCheck(args); handled {
		return report(stderr, args[0], problems)
	}
	root, err := git(".", "rev-parse", "--show-toplevel")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitFail
	}
	r, err := loadRepo(strings.TrimSpace(root))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitFail
	}
	return repoCommand(r, args, stdout, stderr)
}

// inputCheck handles the commands that check a text instead of the repository.
func inputCheck(args []string) (problems []string, handled bool) {
	arg := ""
	if len(args) > 1 {
		arg = args[1]
	}
	switch args[0] {
	case "pr-title":
		if arg == "" {
			arg = os.Getenv("PR_TITLE")
		}
		hits := func(w privateWords) []string { return w.titleHits(arg) }
		return withPrivateWords(checkTitle(arg), hits), true
	case "pr-text":
		body := os.Getenv("PR_BODY")
		if arg != "" {
			data, err := os.ReadFile(arg)
			if err != nil {
				return []string{err.Error()}, true
			}
			body = string(data)
		}
		hits := func(w privateWords) []string { return w.lineHits(body) }
		return withPrivateWords(checkBody(os.Getenv("PR_TITLE"), body), hits), true
	case "commit-msg":
		return commitMsgCheck(arg), true
	}
	return nil, false
}

// withPrivateWords adds the hits of the local private word list to the problems of a text check. The list is looked
// up from the working directory; CI has none, so there the check is unchanged.
func withPrivateWords(problems []string, hits func(privateWords) []string) []string {
	path, err := privateWordsPath(".")
	if err != nil {
		return append(problems, err.Error())
	}
	words := loadPrivateWords(path)
	return append(append(problems, words.problemText()...), hits(words)...)
}

func report(stderr io.Writer, name string, problems []string) int {
	for _, p := range problems {
		fmt.Fprintf(stderr, "[%s] %s\n", name, p)
	}
	if len(problems) > 0 {
		return exitFail
	}
	return exitOK
}

func repoCommand(r *repo, args []string, stdout, stderr io.Writer) int {
	switch args[0] {
	case "agents-sync":
		if err := syncAgents(r); err != nil {
			fmt.Fprintln(stderr, err)
			return exitFail
		}
		return exitOK
	case "commits":
		if len(args) != 2 {
			fmt.Fprintln(stderr, "usage: gates commits <range>")
			return exitUsage
		}
		return report(stderr, "commits", checkCommits(r, args[1]))
	case "coverage":
		return coverageCommand(r, args[1:], stdout, stderr)
	case "issue-form":
		if len(args) != 2 {
			fmt.Fprintln(stderr, "usage: gates issue-form <file>")
			return exitUsage
		}
		return issueFormCommand(r, args[1], stdout, stderr)
	case "tool":
		if len(args) < 2 {
			fmt.Fprintln(stderr, "usage: gates tool <name> [args]")
			return exitUsage
		}
		return toolExit(runTool(r, args[1], args[2:]), stderr)
	}
	return runGates(r, args[0], stdout, stderr)
}

func toolExit(err error, stderr io.Writer) int {
	var exit *exec.ExitError
	switch {
	case err == nil:
		return exitOK
	case errors.As(err, &exit):
		return exit.ExitCode()
	}
	fmt.Fprintln(stderr, err)
	return exitFail
}

// commitMsgCheck validates the commit message file that git passes to its commit-msg hook.
func commitMsgCheck(file string) []string {
	data, err := os.ReadFile(file)
	if err != nil {
		return []string{err.Error()}
	}
	return withPrivateWords(nil, func(w privateWords) []string { return checkCommitMessage(string(data), w) })
}

// checkCommits validates every commit message of a range.
func checkCommits(r *repo, rng string) []string {
	out, err := git(r.root, "log", "--format=%h%x01%B%x00", rng)
	if err != nil {
		return []string{err.Error()}
	}
	words := loadPrivateWords(r.privateWords)
	problems := words.problemText()
	for _, entry := range strings.Split(out, "\x00") {
		hash, msg, ok := strings.Cut(strings.TrimSpace(entry), "\x01")
		if !ok {
			continue
		}
		for _, p := range checkCommitMessage(msg, words) {
			problems = append(problems, hash+": "+p)
		}
	}
	return problems
}

// runGates runs one gate, or all of them, and prints the findings as path:line: [gate] message.
func runGates(r *repo, name string, stdout, stderr io.Writer) int {
	total, matched := 0, false
	for _, g := range repoGates {
		if name != "all" && name != g.name {
			continue
		}
		matched = true
		for _, f := range g.run(r) {
			total++
			fmt.Fprintf(stderr, "%s [%s]\n", f, g.name)
		}
	}
	if !matched {
		fmt.Fprintf(stderr, "unknown gate %q\n%s\n", name, usageErrMsg)
		return exitUsage
	}
	if total > 0 {
		fmt.Fprintf(stderr, "%d finding(s)\n", total)
		return exitFail
	}
	if name == "all" {
		fmt.Fprintf(stdout, "gates: %d passed\n", len(repoGates))
	}
	return exitOK
}
