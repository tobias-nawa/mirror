// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package version

import (
	"errors"
	"regexp"
	"strings"
)

// ErrMaven is the error MavenKey returns for a string that is not a Maven release version mirror serves.
var ErrMaven = errors.New("not a Maven release version")

// maxMavenLen is MAX_VERSION_LENGTH of ComparableVersion in Maven 4, which refuses a longer version
// (compat/maven-artifact in https://github.com/apache/maven).
const maxMavenLen = 256

// mavenTimestamp is the form of a timestamped snapshot version, VERSION_FILE_PATTERN of Artifact in maven-artifact:
// "<base>-<yyyyMMdd.HHmmss>-<build number>".
var mavenTimestamp = regexp.MustCompile(`^.*-[0-9]{8}\.[0-9]{6}-[0-9]+$`)

// MavenKey returns the deny key of a Maven version: the canonical form that ComparableVersion of Maven 3.9 computes
// (https://maven.apache.org/pom.html#version-order-specification). Two versions Maven calls equal have one key:
// "1", "1.0", "1.0.0", "1-ga", and "1.FINAL" are "1", "1.0-RC1" is "1-rc-1", and "1a1" is "1-alpha-1". One key does
// not mean Maven calls the versions equal: "2-2", "2ga2", and "2final2" all have the key "2-2", and Maven orders
// them apart. Nor does one key mean one version: a repository path holds the version as written, so "1.0" and
// "1.0.0" are two versions with two sets of files. The key is lower case and never empty. The policy matches deny
// entries by it, because a deny entry that meets more spellings blocks more; every other entry uses MavenExact.
//
// It refuses a string that is empty, longer than 256 bytes, or holds a byte other than an ASCII letter, a digit,
// ".", "-", "_", or "+", so no space, slash, or non-ASCII digit reaches a repository path or the ordering. It also
// refuses a SNAPSHOT version, plain or timestamped: mirror serves no snapshots, so a policy entry for one would
// block nothing.
func MavenKey(v string) (string, error) {
	if !mavenChars(v) || IsMavenSnapshot(v) {
		return "", ErrMaven
	}
	if k := parseMaven(v).String(); k != "" {
		return k, nil
	}
	// The canonical form of "0", "0.0", and "ga" is empty, and an empty version in a policy entry names every
	// version. No other version has the key "0": a 0 at the end is dropped, and one before a "." stays.
	return "0", nil
}

// MavenExact returns the exact key of a Maven version: the version as written, after the checks of MavenKey. A
// repository path holds the version as written and Maven resolves it by that string, so an allow entry, an
// exemption, or a release for "1.0" names the files under 1.0/ only, never the separately published "1.0.0".
func MavenExact(v string) (string, error) {
	if _, err := MavenKey(v); err != nil {
		return "", err
	}
	return v, nil
}

// IsMavenSnapshot reports a SNAPSHOT version as Maven finds one (ArtifactUtils.isSnapshot in maven-artifact): it
// ends with "SNAPSHOT" in any case, or it is a timestamped snapshot.
func IsMavenSnapshot(v string) bool {
	return strings.HasSuffix(strings.ToLower(v), "snapshot") || mavenTimestamp.MatchString(v)
}

// MavenCompare orders two Maven versions as ComparableVersion of Maven 3.9 does: -1, 0, or 1. It takes any string;
// the caller passes versions that MavenKey took.
func MavenCompare(a, b string) int {
	return parseMaven(a).compare(parseMaven(b))
}

func mavenChars(v string) bool {
	if v == "" || len(v) > maxMavenLen {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("._-+", c) >= 0) {
			return false
		}
	}
	return true
}

// mvKind is the kind of one item of a parsed version. A number is held as its digits: ComparableVersion reads up
// to 9 digits as an int, up to 18 as a long, and more as a BigInteger, and orders the three kinds before it orders
// values, so a number keeps the length class of its digits.
type mvKind uint8

const (
	mvNumber mvKind = iota + 1
	mvString
	mvList
)

// mvItem is an item of ComparableVersion: a number, a qualifier, or a list that a "-" or a change between letters
// and digits starts.
type mvItem struct {
	kind  mvKind
	value string // the digits of a number, or the qualifier after its alias
	// class of a number: 0 for up to 9 digits, 1 for up to 18, 2 for more (MAX_INTITEM_LENGTH and
	// MAX_LONGITEM_LENGTH of ComparableVersion).
	class int
	items []*mvItem
}

// The qualifiers with a fixed order, QUALIFIERS of ComparableVersion. "" is a release.
var mvQualifiers = []string{"alpha", "beta", "milestone", "rc", "snapshot", "", "sp"}

var mvAliases = map[string]string{"ga": "", "final": "", "release": "", "cr": "rc"}

// releaseIndex is the place of "" in mvQualifiers.
const releaseIndex = "5"

func newNumber(digits string) *mvItem {
	digits = stripZeros(digits)
	class := 2
	switch {
	case len(digits) <= 9:
		class = 0
	case len(digits) <= 18:
		class = 1
	}
	return &mvItem{kind: mvNumber, value: digits, class: class}
}

// stripZeros is stripLeadingZeroes of ComparableVersion: it keeps a string of zeros as it is, so "0000000000" stays
// a long.
func stripZeros(s string) string {
	t := strings.TrimLeft(s, "0")
	if t == "" {
		return s
	}
	return t
}

func newQualifier(s string, followedByDigit bool) *mvItem {
	if followedByDigit && len(s) == 1 {
		switch s {
		case "a":
			s = "alpha"
		case "b":
			s = "beta"
		case "m":
			s = "milestone"
		}
	}
	if alias, ok := mvAliases[s]; ok {
		s = alias
	}
	return &mvItem{kind: mvString, value: s}
}

func parseItem(digit bool, s string) *mvItem {
	if digit {
		return newNumber(s)
	}
	return newQualifier(s, false)
}

// mvParser holds the state of parseVersion of ComparableVersion.
type mvParser struct {
	v     string // the version in lower case
	list  *mvItem
	stack []*mvItem
	digit bool // the last character was a digit
	start int  // where the current token starts
}

func (p *mvParser) add(it *mvItem) { p.list.items = append(p.list.items, it) }

// open adds a new list to the current one and makes it current.
func (p *mvParser) open() {
	l := &mvItem{kind: mvList}
	p.add(l)
	p.list = l
	p.stack = append(p.stack, l)
}

// parseMaven is parseVersion of ComparableVersion in Maven 3.9, for ASCII input.
func parseMaven(v string) *mvItem {
	root := &mvItem{kind: mvList}
	p := &mvParser{v: strings.ToLower(v), list: root, stack: []*mvItem{root}}
	for i := 0; i < len(p.v); i++ {
		switch c := p.v[i]; {
		case c == '.' || c == '-':
			p.separator(i, c)
		case '0' <= c && c <= '9':
			p.digitAt(i)
		default:
			p.letterAt(i)
		}
	}
	if len(p.v) > p.start {
		if !p.digit && len(p.list.items) > 0 {
			p.open()
		}
		p.add(parseItem(p.digit, p.v[p.start:]))
	}
	for i := len(p.stack) - 1; i >= 0; i-- {
		p.stack[i].normalize()
	}
	return root
}

// separator ends the token before a "." or "-"; an empty token is 0, and a "-" starts a list.
func (p *mvParser) separator(i int, c byte) {
	if i == p.start {
		p.add(newNumber("0"))
	} else {
		p.add(parseItem(p.digit, p.v[p.start:i]))
	}
	p.start = i + 1
	if c == '-' {
		p.open()
	}
}

// digitAt ends a qualifier before a digit: "1.0.0.X1 < 1.0.0-X2", so a qualifier before a number starts a list of its
// own, and the number another one.
func (p *mvParser) digitAt(i int) {
	if !p.digit && i > p.start {
		if len(p.list.items) > 0 {
			p.open()
		}
		p.add(newQualifier(p.v[p.start:i], true))
		p.start = i
		p.open()
	}
	p.digit = true
}

// letterAt ends a number before a letter, and starts a list for what follows.
func (p *mvParser) letterAt(i int) {
	if p.digit && i > p.start {
		p.add(parseItem(true, p.v[p.start:i]))
		p.start = i
		p.open()
	}
	p.digit = false
}

// isNull reports an item that a trailing position drops: 0, a release qualifier, or an empty list.
func (it *mvItem) isNull() bool {
	switch it.kind {
	case mvNumber:
		return strings.TrimLeft(it.value, "0") == ""
	case mvString:
		return qualifierRank(it.value) == releaseIndex
	}
	return len(it.items) == 0
}

// normalize removes the null items at the end of a list, and stops at the first item that is neither null nor a
// list.
func (it *mvItem) normalize() {
	for i := len(it.items) - 1; i >= 0; i-- {
		last := it.items[i]
		if last.isNull() {
			it.items = append(it.items[:i], it.items[i+1:]...)
		} else if last.kind != mvList {
			break
		}
	}
}

// qualifierRank is comparableQualifier of ComparableVersion: the place of a known qualifier, or "7-" and the
// qualifier, which sorts after every known one.
func qualifierRank(q string) string {
	for i, k := range mvQualifiers {
		if k == q {
			return string(rune('0' + i))
		}
	}
	return "7-" + q
}

// String is the canonical form: the items joined by "." and, before a list, "-".
func (it *mvItem) String() string {
	switch it.kind {
	case mvNumber:
		if t := strings.TrimLeft(it.value, "0"); t != "" {
			return t
		}
		return "0"
	case mvString:
		return it.value
	}
	var b strings.Builder
	for _, sub := range it.items {
		if b.Len() > 0 {
			if sub.kind == mvList {
				b.WriteByte('-')
			} else {
				b.WriteByte('.')
			}
		}
		b.WriteString(sub.String())
	}
	return b.String()
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

// compare is compareTo of the item classes of ComparableVersion. other is nil for a missing item.
func (it *mvItem) compare(other *mvItem) int {
	switch it.kind {
	case mvNumber:
		return it.compareNumber(other)
	case mvString:
		return it.compareString(other)
	}
	return it.compareList(other)
}

func (it *mvItem) compareNumber(other *mvItem) int {
	if other == nil {
		if it.isNull() {
			return 0
		}
		return 1
	}
	if other.kind != mvNumber {
		return 1 // "1.1 > 1-sp" and "1.1 > 1-1"
	}
	if it.class != other.class {
		return sign(it.class - other.class)
	}
	a, b := strings.TrimLeft(it.value, "0"), strings.TrimLeft(other.value, "0")
	if len(a) != len(b) {
		return sign(len(a) - len(b))
	}
	return strings.Compare(a, b)
}

func (it *mvItem) compareString(other *mvItem) int {
	if other == nil {
		return strings.Compare(qualifierRank(it.value), releaseIndex) // "1-rc < 1", "1-ga > 1"
	}
	if other.kind != mvString {
		return -1 // "1.any < 1.1" and "1.any < 1-1"
	}
	return strings.Compare(qualifierRank(it.value), qualifierRank(other.value))
}

func (it *mvItem) compareList(other *mvItem) int {
	if other == nil {
		// The whole list is compared with nothing, MNG-6964.
		for _, sub := range it.items {
			if r := sub.compare(nil); r != 0 {
				return r
			}
		}
		return 0
	}
	switch other.kind {
	case mvNumber:
		return -1 // "1-1 < 1.0.x"
	case mvString:
		return 1 // "1-1 > 1-sp"
	}
	for i := 0; i < len(it.items) || i < len(other.items); i++ {
		var r int
		switch {
		case i >= len(it.items):
			r = -other.items[i].compare(nil)
		case i >= len(other.items):
			r = it.items[i].compare(nil)
		default:
			r = it.items[i].compare(other.items[i])
		}
		if r != 0 {
			return r
		}
	}
	return 0
}
