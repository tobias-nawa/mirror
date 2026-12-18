// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
)

const (
	floorFile = "tools/coverage-floor.txt"
	// minPatch is the share of new and changed statements that tests must run. New code without a test is the code
	// most likely to be wrong, and a total over a large code base hides it.
	minPatch = 80.0
	// raiseHint is how far above the floor the total must be before the gate says to raise the floor. Smaller steps
	// would make every pull request touch the floor file.
	raiseHint = 1.5
)

// coverBlock is one block of statements in a Go cover profile.
type coverBlock struct {
	file       string // path relative to the repository root
	start, end int    // first and last line
	stmts      int
	hit        bool
}

// parseProfile reads a profile written by `go test -coverprofile`. A block can appear once per test binary; it counts
// as covered when any of them ran it.
func parseProfile(text, module string) ([]coverBlock, error) {
	index := map[string]int{}
	var blocks []coverBlock
	for n, line := range strings.Split(text, "\n") {
		if line == "" || strings.HasPrefix(line, "mode:") {
			continue
		}
		colon := strings.LastIndex(line, ":")
		var b coverBlock
		var startCol, endCol, count int
		if colon < 0 {
			return nil, fmt.Errorf("cover profile line %d: no file name", n+1)
		}
		if _, err := fmt.Sscanf(line[colon+1:], "%d.%d,%d.%d %d %d", &b.start, &startCol, &b.end, &endCol, &b.stmts, &count); err != nil {
			return nil, fmt.Errorf("cover profile line %d: %w", n+1, err)
		}
		b.file = strings.TrimPrefix(strings.TrimPrefix(line[:colon], module), "/")
		key := line[:strings.LastIndex(line, " ")]
		i, seen := index[key]
		if !seen {
			i = len(blocks)
			index[key] = i
			blocks = append(blocks, b)
		}
		blocks[i].hit = blocks[i].hit || count > 0
	}
	return blocks, nil
}

type lineRange struct{ first, last int }

var (
	diffFileRE = regexp.MustCompile(`^\+\+\+ b/(.+)$`)
	diffHunkRE = regexp.MustCompile(`^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@`)
)

// changedLines reads `git diff -U0` and returns the added and changed lines of every file.
func changedLines(diff string) map[string][]lineRange {
	out := map[string][]lineRange{}
	file := ""
	for _, line := range strings.Split(diff, "\n") {
		if m := diffFileRE.FindStringSubmatch(line); m != nil {
			file = m[1]
			continue
		}
		m := diffHunkRE.FindStringSubmatch(line)
		if m == nil || file == "" {
			continue
		}
		first, _ := strconv.Atoi(m[1])
		count := 1
		if m[2] != "" {
			count, _ = strconv.Atoi(m[2])
		}
		if count > 0 {
			out[file] = append(out[file], lineRange{first, first + count - 1})
		}
	}
	return out
}

// ratio counts the statements of the blocks that pass the filter, and how many of them were run.
func ratio(blocks []coverBlock, keep func(coverBlock) bool) (covered, all int) {
	for _, b := range blocks {
		if !keep(b) {
			continue
		}
		all += b.stmts
		if b.hit {
			covered += b.stmts
		}
	}
	return covered, all
}

func percent(covered, all int) float64 {
	if all == 0 {
		return 100
	}
	return 100 * float64(covered) / float64(all)
}

// readFloor returns the number in the first line of the floor file that is not a comment.
func readFloor(text string) (float64, error) {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		return strconv.ParseFloat(line, 64)
	}
	return 0, fmt.Errorf("%s holds no number", floorFile)
}

// coverageInput is what the coverage rules need; the command collects it from files and git.
type coverageInput struct {
	blocks    []coverBlock
	floor     float64
	baseFloor float64 // the floor on the base branch, or 0 without a base
	changed   map[string][]lineRange
	hasBase   bool
}

// coverageProblems applies the three rules: the total stays above the floor, the floor only goes up, and changed
// lines are covered. It writes the measured values to w.
func coverageProblems(in coverageInput, w io.Writer) []string {
	var problems []string
	covered, all := ratio(in.blocks, func(coverBlock) bool { return true })
	total := percent(covered, all)
	fmt.Fprintf(w, "coverage: total %.1f%% of %d statements (floor %.1f%%)\n", total, all, in.floor)
	switch {
	case total < in.floor:
		problems = append(problems, fmt.Sprintf("total coverage %.1f%% is below the floor %.1f%%: add tests", total, in.floor))
	case total >= in.floor+raiseHint:
		fmt.Fprintf(w, "coverage: raise the floor in %s to %.1f\n", floorFile, float64(int(total*2))/2)
	}
	if in.floor < in.baseFloor {
		problems = append(problems, fmt.Sprintf("the floor went down from %.1f to %.1f: it only goes up", in.baseFloor, in.floor))
	}
	if !in.hasBase {
		return problems
	}
	covered, all = ratio(in.blocks, func(b coverBlock) bool {
		for _, r := range in.changed[b.file] {
			if b.start <= r.last && r.first <= b.end {
				return true
			}
		}
		return false
	})
	patch := percent(covered, all)
	fmt.Fprintf(w, "coverage: changed lines %.1f%% of %d statements (needs %.1f%%)\n", patch, all, minPatch)
	if patch < minPatch {
		problems = append(problems, fmt.Sprintf("changed lines are covered to %.1f%%, needs %.1f%%: test the new code", patch, minPatch))
	}
	return problems
}

// coverageCommand checks a cover profile. With a base ref it also checks the changed lines against that ref.
func coverageCommand(r *repo, args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 || len(args) > 2 {
		fmt.Fprintln(stderr, "usage: gates coverage <profile> [base ref]")
		return exitUsage
	}
	in, err := r.coverageInput(args[0], args[1:])
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitFail
	}
	return report(stderr, "coverage", coverageProblems(in, stdout))
}

func (r *repo) coverageInput(profile string, base []string) (coverageInput, error) {
	var in coverageInput
	data, err := os.ReadFile(profile)
	if err != nil {
		return in, err
	}
	mod, err := r.read("go.mod")
	if err != nil {
		return in, err
	}
	module := strings.TrimSpace(strings.TrimPrefix(strings.SplitN(string(mod), "\n", 2)[0], "module"))
	if in.blocks, err = parseProfile(string(data), module); err != nil {
		return in, err
	}
	floorText, err := r.read(floorFile)
	if err != nil {
		return in, err
	}
	if in.floor, err = readFloor(string(floorText)); err != nil {
		return in, err
	}
	if len(base) == 0 {
		return in, nil
	}
	in.hasBase = true
	// A base branch without the file has no floor yet.
	if old, err := git(r.root, "show", base[0]+":"+floorFile); err == nil {
		in.baseFloor, _ = readFloor(old)
	}
	mergeBase, err := git(r.root, "merge-base", base[0], "HEAD")
	if err != nil {
		return in, err
	}
	// Against the working tree, so changes that are not committed yet count too. Test files hold no statements of
	// the profile.
	diff, err := git(r.root, "diff", "-U0", strings.TrimSpace(mergeBase), "--", "*.go")
	if err != nil {
		return in, err
	}
	in.changed = changedLines(diff)
	return in, nil
}
