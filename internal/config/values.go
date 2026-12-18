// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"strconv"
	"strings"
)

// Messages for values outside the subset of decision 0020. None repeats the value: a pasted password must not reach
// the terminal or the log (docs/concepts/07-configuration.md).
const (
	msgNotAValue   = "the value is not a string, an integer, true, or false. Write a string in quotes."
	msgMissing     = "missing value after =. Write a value, such as a string in quotes."
	msgInlineTable = "inline tables are not supported. Write the keys under a [table] header."
)

// value reads the value after "=".
func (p *parser) value() (value, *Error) {
	pos := p.pos()
	switch {
	case p.peekIs('"') || p.peekIs('\''):
		s, err := p.stringValue()
		return value{kind: kindString, pos: pos, str: s}, err
	case p.peekIs('['):
		list, err := p.list()
		return value{kind: kindList, pos: pos, list: list}, err
	case p.peekIs('{'):
		return value{}, p.errAt(pos, msgInlineTable)
	}
	tok := p.token()
	switch tok {
	case "":
		return value{}, p.errAt(pos, msgMissing)
	case "true", "false":
		return value{kind: kindBool, pos: pos, flag: tok == "true"}, nil
	}
	n, msg := parseInt(tok)
	if msg != "" {
		return value{}, p.errAt(pos, "%s", msg)
	}
	return value{kind: kindInt, pos: pos, num: n}, nil
}

// token reads a value without quotes up to whitespace, a comment, a comma, a bracket, or the line break.
func (p *parser) token() string {
	start := p.off
	for p.off < len(p.data) && !strings.ContainsRune(" \t\r\n#,[]{}", rune(p.data[p.off])) {
		p.off++
	}
	return string(p.data[start:p.off])
}

// parseInt reads an unsigned decimal integer, the only number of decision 0020. For a number outside the subset the
// message names the form that is refused and how to write the value.
func parseInt(tok string) (int64, string) {
	if msg := refusedNumber(tok); msg != "" {
		return 0, msg
	}
	switch {
	case strings.Trim(tok, "0123456789") != "":
		return 0, msgNotAValue
	case len(tok) > 1 && tok[0] == '0':
		return 0, "integers with a leading zero are not valid TOML. Remove the leading zero."
	}
	n, err := strconv.ParseInt(tok, 10, 64)
	if err != nil {
		return 0, "the integer is larger than 9223372036854775807, the largest integer of TOML 1.0.0."
	}
	return n, ""
}

// refusedNumber returns the message for a TOML number or date outside the subset, or "".
func refusedNumber(tok string) string {
	digits := strings.TrimLeft(tok, "+-")
	isFloat := digits == "inf" || digits == "nan" || startsWithDigit(digits) && strings.ContainsAny(digits, ".eE")
	switch {
	case isDateTime(digits):
		return "dates and times are not supported. Write the time as a string in quotes, such as " +
			`"2026-12-19T00:00:00Z".`
	case !isFloat && !startsWithDigit(digits):
		return msgNotAValue
	case strings.HasPrefix(digits, "0x") || strings.HasPrefix(digits, "0o") || strings.HasPrefix(digits, "0b"):
		return "integers with a base prefix (0x, 0o, 0b) are not supported. Write a decimal number."
	case isFloat:
		return "floats are not supported. Write a whole number."
	case len(digits) != len(tok):
		return "integers with a sign are not supported. Write the number without + or -."
	case strings.Trim(tok, "0123456789_") == "" && strings.Contains(tok, "_"):
		return "integers with an underscore are not supported. Write the digits without _."
	}
	return ""
}

func startsWithDigit(s string) bool { return s != "" && s[0] >= '0' && s[0] <= '9' }

// isDateTime reports the start of a TOML date (1979-05-27) or time (07:32:00).
func isDateTime(s string) bool {
	isDigits := func(s string) bool { return s != "" && strings.Trim(s, "0123456789") == "" }
	return len(s) > 4 && isDigits(s[:4]) && s[4] == '-' || len(s) > 2 && isDigits(s[:2]) && s[2] == ':'
}

// list reads a list of strings. It may span lines and hold comments, and a comma may follow the last entry
// (TOML 1.0.0, Array).
func (p *parser) list() ([]string, *Error) {
	start := p.pos()
	p.off++
	p.inList = true
	items := []string{}
	for {
		if err := p.listSpace(start); err != nil {
			return nil, err
		}
		if p.peekIs(']') {
			break
		}
		s, err := p.listItem()
		if err != nil {
			return nil, err
		}
		p.count()
		items = append(items, s)
		if err := p.listSpace(start); err != nil {
			return nil, err
		}
		if !p.peekIs(',') {
			break
		}
		p.off++
	}
	if !p.peekIs(']') {
		return nil, p.errAt(p.pos(), "expected , or ] in the list. Separate the strings with commas and close the "+
			"list with ].")
	}
	p.off++
	p.inList = false
	return items, nil
}

func (p *parser) listItem() (string, *Error) {
	switch {
	case p.peekIs('"') || p.peekIs('\''):
		return p.stringValue()
	case p.peekIs('['):
		return "", p.errAt(p.pos(), "lists inside a list are not supported. A list holds only strings.")
	case p.peekIs('{'):
		return "", p.errAt(p.pos(), msgInlineTable)
	}
	return "", p.errAt(p.pos(), "a list holds only strings. Write each entry in quotes.")
}

// listSpace skips whitespace, line breaks, and comments between the entries of a list.
func (p *parser) listSpace(start Pos) *Error {
	for {
		p.skipSpace()
		switch {
		case p.eof():
			return p.errAt(start, "the list is not closed. Add ] after the last entry.")
		case p.newline():
		case p.peekIs('#'):
			if err := p.comment(); err != nil {
				return err
			}
		case p.peekIs('\r'):
			return p.errAt(p.pos(), "carriage return without a line feed. Save the file with LF or CRLF line endings.")
		default:
			return nil
		}
	}
}
