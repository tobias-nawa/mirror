// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"fmt"
	"path"
	"regexp"
	"strings"
)

var (
	linkRE       = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	inlineCodeRE = regexp.MustCompile("`[^`]*`")
	headingRE    = regexp.MustCompile(`^#{1,6}\s+(.*?)\s*#*\s*$`)
	slugDropRE   = regexp.MustCompile(`[^a-z0-9 _-]`)
)

// gateLinks checks that every relative Markdown link points to a file in the repository, and that an anchor names a
// heading of the target. Links to other sites are not fetched.
func gateLinks(r *repo) []finding {
	var out []finding
	anchors := map[string]map[string]bool{}
	r.textFiles(func(p string, data []byte) {
		if !hasExt(p, ".md") {
			return
		}
		for i, line := range proseLines(string(data)) {
			for _, m := range linkRE.FindAllStringSubmatch(line, -1) {
				if msg := r.checkLink(p, m[1], anchors); msg != "" {
					out = append(out, finding{p, i + 1, msg})
				}
			}
		}
	})
	return out
}

// proseLines returns the lines of a Markdown file with fenced code blocks and inline code blanked, so that example
// links inside code are not checked. Line numbers stay the same.
func proseLines(text string) []string {
	lines := strings.Split(text, "\n")
	fenced := false
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			fenced = !fenced
			lines[i] = ""
			continue
		}
		if fenced {
			lines[i] = ""
			continue
		}
		lines[i] = inlineCodeRE.ReplaceAllString(line, "")
	}
	return lines
}

func (r *repo) checkLink(from, target string, anchors map[string]map[string]bool) string {
	if strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
		return ""
	}
	file, anchor, _ := strings.Cut(target, "#")
	dest := from
	if file != "" {
		dest = path.Join(path.Dir(from), file)
		if strings.HasPrefix(dest, "../") || dest == ".." {
			return fmt.Sprintf("link %q leaves the repository", target)
		}
		if !r.has(dest) && !r.hasDir(dest) {
			return fmt.Sprintf("link %q: %s does not exist", target, dest)
		}
	}
	if anchor == "" || !hasExt(dest, ".md") {
		return ""
	}
	if _, ok := anchors[dest]; !ok {
		data, _ := r.read(dest)
		anchors[dest] = headingAnchors(string(data))
	}
	if !anchors[dest][strings.ToLower(anchor)] {
		return fmt.Sprintf("link %q: no heading #%s in %s", target, anchor, dest)
	}
	return ""
}

// headingAnchors computes the anchors GitHub generates for the headings of a Markdown file: lower case, punctuation
// removed, spaces turned into hyphens, and a counter appended to repeated headings.
func headingAnchors(text string) map[string]bool {
	out := map[string]bool{}
	count := map[string]int{}
	for _, line := range proseLinesKeepCode(text) {
		m := headingRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		slug := strings.ReplaceAll(slugDropRE.ReplaceAllString(strings.ToLower(m[1]), ""), " ", "-")
		if n := count[slug]; n > 0 {
			out[fmt.Sprintf("%s-%d", slug, n)] = true
		} else {
			out[slug] = true
		}
		count[slug]++
	}
	return out
}

// proseLinesKeepCode drops fenced blocks but keeps inline code, because a heading may contain it.
func proseLinesKeepCode(text string) []string {
	var out []string
	fenced := false
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			fenced = !fenced
			continue
		}
		if !fenced {
			out = append(out, line)
		}
	}
	return out
}
