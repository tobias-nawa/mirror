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

var privatePatterns = []struct {
	re  *regexp.Regexp
	msg string
}{
	{regexp.MustCompile(`/home/[a-z_][a-z0-9_-]*`), "home path: write ~ or <repo>"},
	{regexp.MustCompile(`/Users/[A-Za-z]`), "home path: write ~ or <repo>"},
	{regexp.MustCompile(`[A-Za-z]:\\Users\\`), "home path: write ~ or <repo>"},
	{regexp.MustCompile(`\b(10\.\d{1,3}|192\.168|172\.(1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b`), "private IP address"},
	{regexp.MustCompile(`session_[0-9A-Za-z]{8,}`), "session id"},
	{regexp.MustCompile(`claude\.ai/code`), "session link"},
}

var emailRE = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}`)

// allowedEmail lists addresses that are not personal data: the git remote user and documentation domains.
func allowedEmail(addr string) bool {
	addr = strings.ToLower(addr)
	for _, suffix := range []string{"@github.com", "@users.noreply.github.com", "@example.com", "@example.org", "@example.net"} {
		if strings.HasSuffix(addr, suffix) {
			return true
		}
	}
	return false
}

// gatePrivate keeps machine and personal data out of a public repository.
func gatePrivate(r *repo) []finding {
	return r.eachLine(func(_, line string) string {
		for _, p := range privatePatterns {
			if p.re.MatchString(line) {
				return p.msg
			}
		}
		for _, addr := range emailRE.FindAllString(line, -1) {
			if !allowedEmail(addr) {
				return "email address"
			}
		}
		return ""
	})
}
