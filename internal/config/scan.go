// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"bytes"
	"fmt"
	"unicode/utf8"
)

// parser holds the state of one Parse call. It reads the file once, front to back.
type parser struct {
	name      string
	data      []byte
	lim       limits
	off       int // the next byte to read
	line      int // the line of off
	lineStart int // the offset of the first byte of that line
	root      *Table
	cur       *Table // the table that keys go to; nil after a broken header
	inList    bool   // an error inside a list skips to the end of the list
	entries   int
	errs      ErrorList
	stopped   bool
}

func (p *parser) eof() bool { return p.off >= len(p.data) }

func (p *parser) peekIs(c byte) bool { return p.off < len(p.data) && p.data[p.off] == c }

func (p *parser) hasPrefix(s string) bool { return bytes.HasPrefix(p.data[p.off:], []byte(s)) }

// pos returns the position of off. Columns count characters, so a message points at the same place as an editor.
func (p *parser) pos() Pos { return p.posAt(p.off) }

// posAt returns the position of an offset on the current line.
func (p *parser) posAt(off int) Pos {
	return Pos{Line: p.line, Column: utf8.RuneCount(p.data[p.lineStart:off]) + 1}
}

func (p *parser) errAt(pos Pos, format string, args ...any) *Error {
	return &Error{File: p.name, Pos: pos, Msg: fmt.Sprintf(format, args...)}
}

// fail records a finding. Past maxErrors it records a last line that says so and stops the parse.
func (p *parser) fail(err *Error) {
	if p.stopped {
		return
	}
	if len(p.errs) == maxErrors {
		p.errs = append(p.errs, p.errAt(err.Pos, "stopped after %d errors. Fix these and check the file again.", maxErrors))
		p.stopped = true
		return
	}
	p.errs = append(p.errs, err)
}

// count adds one key, table, or list entry. Past the limit it records a finding and stops the parse; the statement
// in progress ends normally, and no later one is read.
func (p *parser) count() {
	p.entries++
	if p.entries != p.lim.entries+1 {
		return
	}
	p.fail(p.errAt(p.pos(),
		"the file has more than %d keys, tables, and list entries. Remove entries that are not needed.", p.lim.entries))
	p.stopped = true
}

// skipSpace skips the whitespace of TOML: space and tab.
func (p *parser) skipSpace() {
	for p.off < len(p.data) && (p.data[p.off] == ' ' || p.data[p.off] == '\t') {
		p.off++
	}
}

// newline consumes one line break, LF or CRLF, and reports whether there was one.
func (p *parser) newline() bool {
	switch {
	case p.peekIs('\n'):
		p.off++
	case p.hasPrefix("\r\n"):
		p.off += 2
	default:
		return false
	}
	p.line++
	p.lineStart = p.off
	return true
}

// comment consumes a comment up to the line break. TOML 1.0.0 does not permit control characters other than tab in
// a comment.
func (p *parser) comment() *Error {
	for p.off < len(p.data) && p.data[p.off] != '\n' {
		r, size := utf8.DecodeRune(p.data[p.off:])
		if r == '\r' && p.hasPrefix("\r\n") {
			return nil
		}
		if isTOMLControl(r) {
			return p.errAt(p.pos(), "control character %U in a comment. Remove it.", r)
		}
		p.off += size
	}
	return nil
}

// endOfLine consumes what may follow a value or a header: whitespace, a comment, and the line break.
func (p *parser) endOfLine() *Error {
	p.skipSpace()
	if p.peekIs('#') {
		if err := p.comment(); err != nil {
			return err
		}
	}
	switch {
	case p.eof() || p.newline():
		return nil
	case p.peekIs('\r'):
		return p.errAt(p.pos(), "carriage return without a line feed. Save the file with LF or CRLF line endings.")
	}
	return p.errAt(p.pos(), "unexpected text at the end of the line. Put each key = value and each header on a line "+
		"of its own.")
}

// skipLine moves to the start of the next line. It follows a finding, so the next line is read on its own.
func (p *parser) skipLine() {
	i := bytes.IndexByte(p.data[p.off:], '\n')
	if i < 0 {
		p.off = len(p.data)
		return
	}
	p.off += i
	p.newline()
}

// skipList follows a finding inside a list: it moves past the "]" that closes the list, so the entries on the next
// lines do not show up as findings of their own. A line that starts with "[" is a header and ends the skip.
func (p *parser) skipList() {
	for !p.eof() {
		switch p.data[p.off] {
		case '\n':
			p.newline()
			if bytes.HasPrefix(bytes.TrimLeft(p.data[p.off:], " \t"), []byte("[")) {
				return
			}
		case '#':
			p.skipTo('\n')
		case '"', '\'':
			p.skipQuoted(p.data[p.off])
		case ']':
			p.skipLine()
			return
		default:
			p.off++
		}
	}
}

// skipTo moves to the next c on the current line, or to the line break.
func (p *parser) skipTo(c byte) {
	for p.off < len(p.data) && p.data[p.off] != c && p.data[p.off] != '\n' {
		p.off++
	}
}

// skipQuoted moves past a string that starts at off, or to the line break when the string does not end.
func (p *parser) skipQuoted(q byte) {
	p.off++
	for p.off < len(p.data) && p.data[p.off] != '\n' {
		c := p.data[p.off]
		p.off++
		if c == q {
			return
		}
		if c == '\\' && q == '"' && p.off < len(p.data) && p.data[p.off] != '\n' {
			p.off++
		}
	}
}

// isTOMLControl reports the control characters that TOML 1.0.0 does not permit in comments and literal strings:
// U+0000 to U+0008, U+000A to U+001F, and U+007F.
func isTOMLControl(r rune) bool {
	return r < 0x20 && r != '\t' || r == 0x7F
}

// precheck checks the whole file before the parse: its size, the length of each line, and UTF-8. A file that fails
// is not parsed, so the parser can rely on valid UTF-8 and short lines.
func (p *parser) precheck() bool {
	if len(p.data) > p.lim.fileSize {
		p.fail(p.errAt(Pos{}, "the file has %d bytes; the limit is %d. Remove what is not needed.",
			len(p.data), p.lim.fileSize))
		return false
	}
	if bytes.HasPrefix(p.data, []byte("\xEF\xBB\xBF")) {
		p.fail(p.errAt(Pos{1, 1}, "the file starts with a byte order mark. Save it as UTF-8 without one."))
		return false
	}
	rest := p.data
	for line := 1; len(rest) > 0 && !p.stopped; line++ {
		text, after, _ := bytes.Cut(rest, []byte("\n"))
		rest = after
		text = bytes.TrimSuffix(text, []byte("\r"))
		if len(text) > p.lim.lineLength {
			p.fail(p.errAt(Pos{line, 1}, "the line has %d bytes; the limit is %d. Write a long list over several lines.",
				len(text), p.lim.lineLength))
		}
		if !utf8.Valid(text) {
			p.fail(p.errAt(Pos{line, validRunes(text) + 1}, "the text is not valid UTF-8. Save the file as UTF-8."))
		}
	}
	return len(p.errs) == 0
}

// validRunes counts the characters before the first byte that is not valid UTF-8, or before the end.
func validRunes(b []byte) int {
	for n := 0; ; n++ {
		r, size := utf8.DecodeRune(b)
		if r == utf8.RuneError && size <= 1 {
			return n
		}
		b = b[size:]
	}
}
