// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"fmt"
	"regexp"
	"strings"
)

// gateASCII allows only printable ASCII, tabs, and LF. That rules out em dashes, typographic quotes, invisible
// characters that can hide instructions from a reviewer, and CRLF line endings.
func gateASCII(r *repo) []finding {
	return r.eachLine(func(_, line string) string {
		for i := 0; i < len(line); i++ {
			switch c := line[i]; {
			case c == '\r':
				return "CR character: files use LF line endings"
			case c > 126:
				return fmt.Sprintf("non-ASCII byte 0x%02x at column %d: write plain ASCII", c, i+1)
			case c < 32 && c != '\t':
				return fmt.Sprintf("control character 0x%02x at column %d", c, i+1)
			}
		}
		return ""
	})
}

// The words are joined with underscores so that this file does not trip its own gate.
var germanWords = strings.Split(
	"und_nicht_oder_wird_werden_eine_einen_einer_dass_auch_kein_keine_wenn_diese_dieser_sind_wurde_fuer_ueber"+
		"_muss_nur_noch_bei_aus_zum_zur", "_")

var wordRE = regexp.MustCompile(`[A-Za-z_]+`)

// minGermanWords is how many different German function words make a line count as German. One or two can be names
// or abbreviations; three in one line is a sentence.
const minGermanWords = 3

// gateEnglish catches German text. It is a heuristic for the language the maintainer speaks, not a language detector.
func gateEnglish(r *repo) []finding {
	known := map[string]bool{}
	for _, w := range germanWords {
		known[w] = true
	}
	return r.eachLine(func(_, line string) string {
		hits := map[string]bool{}
		for _, w := range wordRE.FindAllString(line, -1) {
			if w = strings.ToLower(w); known[w] {
				hits[w] = true
			}
		}
		if len(hits) >= minGermanWords {
			return "looks like German: repository content is US English"
		}
		return ""
	})
}

// gateConflicts finds merge conflict markers that were committed by accident.
func gateConflicts(r *repo) []finding {
	return r.eachLine(func(_, line string) string {
		if strings.HasPrefix(line, "<<<<<<< ") || strings.HasPrefix(line, ">>>>>>> ") {
			return "merge conflict marker"
		}
		return ""
	})
}
