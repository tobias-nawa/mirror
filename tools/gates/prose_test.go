// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import "testing"

func TestProse(t *testing.T) {
	md := func(text string) map[string]string { return map[string]string{"docs/a.md": text} }
	runCases(t, []gateCase{
		{"clean", gateProse, md("# Title\n\nHolds back a new version for 3 days. Coverage is 91.1%.\n"), ""},
		{"marketing word", gateProse, md("A Robust cache.\n"), `docs/a.md:1: marketing word "robust"`},
		{"inflected marketing word", gateProse, md("\nIt leverages the cache.\n"), `docs/a.md:2: marketing word "leverages"`},
		{"filler phrase", gateProse, md("Run it in order to check.\n"), `filler "in order to"`},
		{"filler at line start", gateProse, md("Note that it fails closed.\n"), `filler "note that"`},
		{"UK spelling", gateProse, md("The colour of the licence.\n"), `UK spelling "colour": write "color"`},
		{"second finding on a line", gateProse, md("The colour of the licence.\n"), `UK spelling "licence": write "license"`},
		{"space before percent", gateProse, md("Coverage is 91.1 %.\n"), "space before %"},
		{"points to the style page", gateProse, md("A seamless start.\n"), "(docs/contribute/style.md)"},
		{"word in backticks", gateProse, md("Do not write `robust` or `in order to`.\n"), ""},
		{"word in quotes", gateProse, md("Before: \"A robust, seamless cooldown.\"\n"), ""},
		{"word in a code block", gateProse, md("```sh\necho robust 5 %\n```\n"), ""},
		{"word in a link target", gateProse, md("See [the page](https://example.org/colour/robust) and https://example.org/grey.\n"), ""},
		{"US words that contain a UK stem", gateProse, md("An organism, an optimistic guess, a cancellation, an analysis.\n"), ""},
		{"percent in a format string", gateProse, md("The verb 5 %s is not prose.\n"), ""},
		{"other file types", gateProse, map[string]string{"a.txt": "A robust colour.\n", "a.go": "// robust\n"}, ""},
	})
}
