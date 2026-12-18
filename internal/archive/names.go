// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package archive

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// checkName returns the rule that name breaks, or an empty string. The rules refuse every form that leaves a folder
// or names a different file or a device on Linux, macOS, or Windows, whatever the system mirror runs on: the check
// uses no function of path/filepath, whose answer depends on the system. A directory name may end in one slash.
//
// The model is the file path rule of Go modules (CheckFilePath in golang.org/x/mod/module), and the Windows rules
// come from https://learn.microsoft.com/windows/win32/fileio/naming-a-file.
func checkName(name string, dir bool) string {
	switch {
	case name == "":
		return RuleNameEmpty
	case !utf8.ValidString(name):
		return RuleNameEncoding
	case strings.IndexFunc(name, unicode.IsControl) >= 0:
		// NUL ends a name in C, and a newline splits the lines of a Go module hash (dirhash.Hash1).
		return RuleNameControl
	case strings.IndexFunc(name, isFormatChar) >= 0:
		// Zero-width and bidirectional characters (category Cf) make two names look alike or reorder the text.
		return RuleNameFormatChar
	case strings.IndexFunc(name, changesUnderNormalization) >= 0:
		return RuleNameNormalization
	case strings.Contains(name, `\`):
		// Windows reads a backslash as a separator, so "a\..\..\b" leaves the folder there.
		return RuleNameBackslash
	case name[0] == '/':
		return RuleNameAbsolute
	}
	if dir {
		name = strings.TrimSuffix(name, "/")
	}
	if len(name) >= 2 && name[1] == ':' && isASCIILetter(name[0]) {
		// "C:" and "C:x" name a drive or the current folder of a drive on Windows.
		return RuleNameDrive
	}
	if strings.ContainsAny(name, `:*?<>|"`) {
		// Reserved on Windows; a colon also opens an NTFS stream, as in "a.txt::$DATA".
		return RuleNameReservedChar
	}
	return checkElements(name)
}

func isFormatChar(r rune) bool { return unicode.Is(unicode.Cf, r) }

// changesUnderNormalization finds the characters that Unicode normalization can join with, or split from, another
// character. macOS compares names after normalization, so "e" followed by U+0301 and U+00E9 name the same file
// there. The standard library has no normalization and mirror adds no dependency for it, so the rule refuses
// combining marks (categories Mn, Mc, Me), the conjoining Hangul jamo that a decomposed Hangul syllable consists
// of, and the CJK compatibility ideographs, which normalize to other ideographs. This also refuses valid names in
// scripts that need combining marks; that is a deliberate choice to fail closed.
func changesUnderNormalization(r rune) bool {
	switch {
	case unicode.In(r, unicode.Mn, unicode.Mc, unicode.Me):
		return true
	case 0x1100 <= r && r <= 0x11ff, 0xa960 <= r && r <= 0xa97f, 0xd7b0 <= r && r <= 0xd7ff:
		return true
	case 0xf900 <= r && r <= 0xfaff, 0x2f800 <= r && r <= 0x2fa1f:
		return true
	}
	return false
}

// checkElements refuses ".." anywhere first, then the first other rule an element breaks. An unclean name such as
// "a//b" or "./a" names the same file as a clean one, which would hide a duplicate from the duplicate check.
func checkElements(name string) string {
	if strings.Contains("/"+name+"/", "/../") {
		return RuleNameDotDot
	}
	for elem := range strings.SplitSeq(name, "/") {
		switch {
		case elem == "" || elem == ".":
			return RuleNameNotClean
		case strings.HasSuffix(elem, ".") || strings.HasSuffix(elem, " "):
			// Windows drops a trailing dot or space, so "a." and "a" name the same file there.
			return RuleNameTrailing
		case isReservedName(elem):
			return RuleNameReserved
		}
	}
	return ""
}

func isASCIILetter(c byte) bool {
	return ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}

// isReservedName reports a Windows device name, in any case and with any extension: "nul.txt" opens the device
// NUL. Windows ignores spaces before the extension, and counts the superscript digits 1, 2, and 3 as digits of COM
// and LPT. CONIN$ and CONOUT$ open the console like CON.
func isReservedName(elem string) bool {
	base, _, _ := strings.Cut(elem, ".")
	base = strings.TrimRight(base, " ")
	switch {
	case len(base) == 3:
		return equalAny(base, "CON", "PRN", "AUX", "NUL")
	case len(base) >= 4 && equalAny(base[:3], "COM", "LPT"):
		digit := base[3:]
		return len(digit) == 1 && '0' <= digit[0] && digit[0] <= '9' || equalAny(digit, "\u00b9", "\u00b2", "\u00b3")
	}
	return equalAny(base, "CONIN$", "CONOUT$")
}

func equalAny(s string, list ...string) bool {
	for _, v := range list {
		if strings.EqualFold(s, v) {
			return true
		}
	}
	return false
}

type nameKind uint8

const (
	kindFile nameKind = iota + 1
	kindDir
	kindParent
)

// nameSet finds names that collide: the same name under case folding, or a file where another name needs a
// folder. A Go module zip must not have two names equal under strings.EqualFold (https://go.dev/ref/mod#zip-files),
// and such names collide on the case-insensitive file systems of Windows and macOS.
//
// Every folder above a name is recorded, so the set counts the folders that names imply against max as entries.
// That bounds its memory: a deep name cannot add more folders than the entry limit allows.
type nameSet struct {
	seen    map[string]nameKind
	max     int
	entries int
}

func newNameSet(maxEntries int) *nameSet {
	return &nameSet{seen: map[string]nameKind{}, max: maxEntries}
}

// add records an entry and the folders above it. A directory "a/" may follow a name "a/b" that implied it.
func (s *nameSet) add(name string, dir bool) error {
	key := name
	if dir {
		key = strings.TrimSuffix(key, "/")
	}
	key = foldName(key)
	switch s.seen[key] {
	case kindFile, kindDir:
		return &RuleError{Rule: RuleDuplicate, Name: name}
	case kindParent:
		if !dir {
			return &RuleError{Rule: RuleDuplicate, Name: name}
		}
		s.seen[key] = kindDir
		return nil
	}
	if err := s.count(); err != nil {
		return err
	}
	s.seen[key] = kindFile
	if dir {
		s.seen[key] = kindDir
	}
	return s.addParents(name, key)
}

func (s *nameSet) addParents(name, key string) error {
	for i := strings.LastIndexByte(key, '/'); i > 0; i = strings.LastIndexByte(key[:i], '/') {
		switch s.seen[key[:i]] {
		case kindFile:
			return &RuleError{Rule: RuleDuplicate, Name: name}
		case kindDir, kindParent:
			// The folders above were recorded with this one.
			return nil
		}
		if err := s.count(); err != nil {
			return err
		}
		s.seen[key[:i]] = kindParent
	}
	return nil
}

func (s *nameSet) count() error {
	s.entries++
	if s.entries > s.max {
		return &LimitError{Limit: LimitEntries, Max: int64(s.max)}
	}
	return nil
}

// foldName maps every rune to one key for its case: the smallest rune of the case folding orbit of its simple
// upper case. Two names equal under strings.EqualFold get the same key, and so do two names that the NTFS upcase
// table, which holds simple upper case mappings, makes equal: "f" U+0131 "le" and "file" both become "FILE".
// Foldings that turn one rune into several, such as U+00DF into "ss", are not covered; Go and NTFS do not apply
// them either.
func foldName(name string) string {
	var b strings.Builder
	b.Grow(len(name))
	for _, r := range name {
		r = unicode.ToUpper(r)
		for {
			next := unicode.SimpleFold(r)
			if next <= r {
				r = next
				break
			}
			r = next
		}
		b.WriteRune(r)
	}
	return b.String()
}
