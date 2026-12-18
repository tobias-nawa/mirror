// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package pypi

import (
	"regexp"
	"strings"
)

// versionPattern is the pattern of the version specifiers specification that accepts every spelling a version may
// have before normalization, without the surrounding whitespace, which no file name holds
// (https://packaging.python.org/en/latest/specifications/version-specifiers/, "Appendix: Parsing version strings
// with regular expressions"). Go's regexp runs in time linear in the input.
var versionPattern = regexp.MustCompile(`(?i)^v?` +
	`(?:(?P<epoch>[0-9]+)!)?` +
	`(?P<release>[0-9]+(?:\.[0-9]+)*)` +
	`(?P<pre>[-_.]?(?P<pre_l>alpha|beta|preview|pre|rc|a|b|c)[-_.]?(?P<pre_n>[0-9]+)?)?` +
	`(?P<post>(?:-(?P<post_n1>[0-9]+))|(?:[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>[0-9]+)?))?` +
	`(?P<dev>[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>[0-9]+)?)?` +
	`(?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?$`)

// preLabels maps the spellings of a pre-release to the normal form ("Pre-release spelling").
var preLabels = map[string]string{
	"a": "a", "alpha": "a", "b": "b", "beta": "b", "rc": "rc", "c": "rc", "pre": "rc", "preview": "rc",
}

// normalizeVersion returns the normal form of a version, as the version specifiers specification defines it in
// "Normalization": lower case, integers without leading zeros, the canonical spelling and separators of the
// pre-release, post-release, and development segments, an explicit 0 where a number is implied, no leading "v",
// and "." between the parts of a local label. A string that is no valid version gives false; pip ignores such
// versions, and the policy cannot match an entry against one.
func normalizeVersion(s string) (string, bool) {
	m := versionPattern.FindStringSubmatch(s)
	if m == nil {
		return "", false
	}
	g := func(name string) string { return strings.ToLower(m[versionPattern.SubexpIndex(name)]) }
	var b strings.Builder
	if e := g("epoch"); e != "" && trimZeros(e) != "0" {
		b.WriteString(trimZeros(e) + "!")
	}
	for i, part := range strings.Split(g("release"), ".") {
		if i > 0 {
			b.WriteByte('.')
		}
		b.WriteString(trimZeros(part))
	}
	if l := g("pre_l"); l != "" {
		b.WriteString(preLabels[l] + number(g("pre_n")))
	}
	if g("post") != "" {
		b.WriteString(".post" + number(g("post_n1")+g("post_n2")))
	}
	if g("dev") != "" {
		b.WriteString(".dev" + number(g("dev_n")))
	}
	if l := g("local"); l != "" {
		b.WriteString("+" + strings.NewReplacer("-", ".", "_", ".").Replace(l))
	}
	return b.String(), true
}

// trimZeros writes an integer in its normal form: "00" is "0" and "09000" is "9000" ("Integer Normalization").
func trimZeros(s string) string {
	t := strings.TrimLeft(s, "0")
	if t == "" {
		return "0"
	}
	return t
}

// number is the normal form of an optional number: an omitted one is 0.
func number(s string) string {
	if s == "" {
		return "0"
	}
	return trimZeros(s)
}
