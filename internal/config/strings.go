// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// isControl reports a control character that mirror refuses in a string or a key, written or as an escape: every
// one of Unicode category Cc except tab. TOML 1.0.0 permits U+0080 to U+009F and escaped control characters; no
// setting needs them, and a line break in a value could forge a line in a log.
func isControl(r rune) bool {
	return r != '\t' && unicode.IsControl(r)
}

// simpleKey reads one bare or double-quoted key (TOML 1.0.0, Keys). what names the expected text in the message.
func (p *parser) simpleKey(what string) (string, Pos, *Error) {
	pos := p.pos()
	switch {
	case p.peekIs('"'):
		if p.hasPrefix(`"""`) {
			return "", pos, p.errAt(pos, "a key cannot be a string over several lines. Write the key in double quotes.")
		}
		k, err := p.basicString()
		if err == nil && k == "" {
			err = p.errAt(pos, "empty key. Write a name between the quotes.")
		}
		return k, pos, err
	case p.peekIs('\''):
		return "", pos, p.errAt(pos, "keys in single quotes are not supported. Write the key in double quotes.")
	}
	start := p.off
	for p.off < len(p.data) && isBareChar(rune(p.data[p.off])) {
		p.off++
	}
	if p.off == start {
		return "", pos, p.errAt(pos, "expected %s.", what)
	}
	return string(p.data[start:p.off]), pos, nil
}

// stringValue reads a string in double or single quotes on one line.
func (p *parser) stringValue() (string, *Error) {
	if p.hasPrefix(`"""`) || p.hasPrefix(`'''`) {
		return "", p.errAt(p.pos(), "strings over several lines are not supported. Write the string on one line.")
	}
	if p.peekIs('"') {
		return p.basicString()
	}
	return p.literalString()
}

// basicString reads a string in double quotes, with the escapes of TOML 1.0.0.
func (p *parser) basicString() (string, *Error) {
	start := p.off
	p.off++
	var b strings.Builder
	for !p.eof() {
		r, size := utf8.DecodeRune(p.data[p.off:])
		switch {
		case r == '"':
			p.off++
			return b.String(), nil
		case r == '\\':
			if err := p.escape(&b); err != nil {
				return "", err
			}
			continue
		case r == '\n':
			return "", p.unclosed(start, '"')
		case isControl(r):
			return "", p.errAt(p.pos(), "control character %U in a string. Remove it.", r)
		}
		b.WriteRune(r)
		p.off += size
	}
	return "", p.unclosed(start, '"')
}

// literalString reads a string in single quotes: no escapes, as TOML 1.0.0 defines.
func (p *parser) literalString() (string, *Error) {
	start := p.off
	p.off++
	for !p.eof() {
		r, size := utf8.DecodeRune(p.data[p.off:])
		switch {
		case r == '\'':
			p.off++
			return string(p.data[start+1 : p.off-1]), nil
		case r == '\n':
			return "", p.unclosed(start, '\'')
		case isControl(r):
			return "", p.errAt(p.pos(), "control character %U in a string. Remove it.", r)
		}
		p.off += size
	}
	return "", p.unclosed(start, '\'')
}

func (p *parser) unclosed(start int, q byte) *Error {
	return p.errAt(p.posAt(start), "the string is not closed on this line. Add the closing %c.", q)
}

// escape reads one escape after a backslash. TOML 1.0.0 defines \b \t \n \f \r \" \\ \uXXXX and \UXXXXXXXX and
// reserves every other one.
func (p *parser) escape(b *strings.Builder) *Error {
	pos := p.pos()
	if p.off+1 >= len(p.data) {
		return p.errAt(pos, "the string is not closed on this line. Add the closing \".")
	}
	c := p.data[p.off+1]
	switch c {
	case '"', '\\':
		b.WriteByte(c)
	case 't':
		b.WriteByte('\t')
	case 'b', 'f', 'n', 'r':
		return p.errAt(pos, "the escape \\%c is a control character. A value is one line of text; remove it.", c)
	case 'u':
		return p.unicodeEscape(b, pos, 4)
	case 'U':
		return p.unicodeEscape(b, pos, 8)
	default:
		return p.errAt(pos, "unknown escape. TOML defines \\b \\t \\n \\f \\r \\\" \\\\ \\uXXXX and \\UXXXXXXXX; "+
			"write \\\\ for a backslash.")
	}
	p.off += 2
	return nil
}

// unicodeEscape reads \u with 4 or \U with 8 hex digits. The code must be a Unicode scalar value (TOML 1.0.0).
func (p *parser) unicodeEscape(b *strings.Builder, pos Pos, digits int) *Error {
	begin := p.off + 2
	end := begin + digits
	if end > len(p.data) || !isHex(p.data[begin:end]) {
		return p.errAt(pos, "the escape \\%c needs %d hex digits.", p.data[p.off+1], digits)
	}
	v, err := strconv.ParseUint(string(p.data[begin:end]), 16, 32)
	if err != nil || v > utf8.MaxRune || !utf8.ValidRune(rune(v)) {
		return p.errAt(pos, "the escape does not name a Unicode character. Use a code from U+0000 to U+10FFFF, "+
			"without U+D800 to U+DFFF.")
	}
	r := rune(v)
	switch {
	case isControl(r):
		return p.errAt(pos, "the escape is the control character %U. A value is one line of text; remove it.", r)
	}
	b.WriteRune(r)
	p.off = end
	return nil
}

func isHex(b []byte) bool {
	for _, c := range b {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}
