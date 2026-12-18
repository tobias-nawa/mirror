// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"fmt"
	"regexp"
	"strings"
)

// The lists below are the part of docs/contribute/style.md that a program can find without judging meaning. Words
// with a second, plain meaning (key, just, ensure, overall) are left to the reader of that page.

// hypeWords are marketing words that say nothing a number would not say better.
var hypeWords = map[string]bool{
	"robust": true, "seamless": true, "seamlessly": true, "powerful": true, "comprehensive": true, "crucial": true,
	"leverage": true, "leverages": true, "leveraged": true, "leveraging": true, "delve": true, "delves": true,
	"flagship": true, "showcase": true, "showcases": true, "boasts": true,
}

// fillerPhrases add words and no fact.
var fillerPhrases = []string{
	"it is worth noting", "note that", "in order to", "moreover", "furthermore", "serves as", "allows you to",
}

// ukSpellings maps a UK spelling to the US one. Only exact forms are listed: a prefix match would also catch US
// words such as "organism", "optimistic", or "cancellation".
var ukSpellings = map[string]string{
	"colour": "color", "colours": "colors", "coloured": "colored", "behaviour": "behavior", "behaviours": "behaviors",
	"licence": "license", "licences": "licenses", "licenced": "licensed", "centre": "center", "centres": "centers",
	"optimise": "optimize", "optimised": "optimized", "optimisation": "optimization", "organise": "organize",
	"organised": "organized", "organisation": "organization", "organisations": "organizations", "favour": "favor",
	"favourite": "favorite", "honour": "honor", "analyse": "analyze", "analysed": "analyzed", "catalogue": "catalog",
	"catalogues": "catalogs", "defence": "defense", "grey": "gray", "artefact": "artifact", "artefacts": "artifacts",
	"judgement": "judgment", "initialise": "initialize", "initialised": "initialized", "recognise": "recognize",
	"recognised": "recognized", "cancelled": "canceled", "cancelling": "canceling", "labelled": "labeled",
	"labelling": "labeling", "whilst": "while", "amongst": "among", "programme": "program",
}

var (
	quotedRE       = regexp.MustCompile(`"[^"]*"`)
	linkTargetRE   = regexp.MustCompile(`\]\([^)]*\)|https?://\S+`)
	spacedPercent  = regexp.MustCompile(`[0-9] %([^A-Za-z]|$)`)
	proseStyleHint = " (docs/contribute/style.md)"
)

// gateProse checks the prose of Markdown files. Text in backticks, in double quotes, in code blocks, and in link
// targets is not checked, so a page can still name a word or link to a page whose address contains one.
func gateProse(r *repo) []finding {
	var out []finding
	r.textFiles(func(p string, data []byte) {
		if !hasExt(p, ".md") {
			return
		}
		for i, line := range proseLines(string(data)) {
			line = linkTargetRE.ReplaceAllString(quotedRE.ReplaceAllString(line, ""), "")
			for _, msg := range proseProblems(line) {
				out = append(out, finding{p, i + 1, msg + proseStyleHint})
			}
		}
	})
	return out
}

// proseProblems returns what is wrong with one line of prose.
func proseProblems(line string) []string {
	var out []string
	for _, w := range wordRE.FindAllString(line, -1) {
		w = strings.ToLower(w)
		if hypeWords[w] {
			out = append(out, fmt.Sprintf("marketing word %q: give a number or delete it", w))
		}
		if us, ok := ukSpellings[w]; ok {
			out = append(out, fmt.Sprintf("UK spelling %q: write %q", w, us))
		}
	}
	lower := strings.ToLower(line)
	for _, phrase := range fillerPhrases {
		if strings.Contains(lower, phrase) {
			out = append(out, fmt.Sprintf("filler %q: say it plainly or delete it", phrase))
		}
	}
	if spacedPercent.MatchString(line) {
		out = append(out, "space before %: write 91.1% without a space")
	}
	return out
}
