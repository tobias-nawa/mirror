// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package config reads the mirror config file, a strict subset of TOML 1.0.0
// (docs/decisions/0020-config-file-format.md).
//
// Parse turns a file into a tree of tables. Every file it accepts is valid TOML 1.0.0 and has the same values for
// a TOML parser. It accepts comments, [table] and [[list]] headers with dotted names, bare and double-quoted keys,
// strings on one line in double or single quotes, unsigned decimal integers, true and false, and lists of strings.
// It refuses the rest of TOML with a message that says how to write the value.
package config

// Parse reads a config file. name is the file name that each finding starts with, as given; data is the content,
// at most MaxFileSize bytes.
//
// On failure the error is an ErrorList with every finding, up to 20, each with line, column, and reason. No finding
// repeats a value, a key, or a table name from the file: a secret pasted in a broken line must not reach the output.
func Parse(name string, data []byte) (*Document, error) {
	return parse(name, data, defaultLimits)
}

func parse(name string, data []byte, lim limits) (*Document, error) {
	p := &parser{name: name, data: data, lim: lim, line: 1}
	p.root = newTable(name, nil, Pos{1, 1})
	p.root.defined = true
	p.cur = p.root
	if p.precheck() {
		for !p.eof() && !p.stopped {
			p.statement()
		}
	}
	if err := p.errs.errOrNil(); err != nil {
		return nil, err
	}
	return &Document{name: name, root: p.root}, nil
}

// statement reads one line: empty, a comment, a header, or a key with its value. After a finding it moves to the
// next line, or past the end of a value over several lines, so one mistake gives one finding.
func (p *parser) statement() {
	p.skipSpace()
	var err *Error
	switch {
	case p.eof():
		return
	case p.peekIs('['):
		err = p.header()
	case p.peekIs('\n') || p.peekIs('\r') || p.peekIs('#'):
		err = p.endOfLine()
	default:
		err = p.keyValue()
	}
	if err == nil {
		return
	}
	p.fail(err)
	if p.valueAt != nil {
		p.reset(*p.valueAt)
		p.valueAt = nil
		if p.skipValue() {
			return
		}
	}
	p.skipLine()
}

// keyValue reads "key = value". The value is stored before the end of the line is checked, so a finding about the
// key leaves the parser on the line of the key or of the "]" that ends a list.
func (p *parser) keyValue() *Error {
	key, keyPos, err := p.simpleKey("a key, a [table] header, or a comment")
	if err != nil {
		return err
	}
	p.skipSpace()
	if p.peekIs('.') {
		return p.dottedKey(keyPos)
	}
	if !p.peekIs('=') {
		return p.errAt(p.pos(), "expected = after the key. Write key = value on one line.")
	}
	p.off++
	p.skipSpace()
	p.count()
	p.markValue()
	v, err := p.value()
	if err != nil {
		return err
	}
	p.valueAt = nil
	if err := p.setKey(key, keyPos, v); err != nil {
		return err
	}
	return p.endOfLine()
}

// dottedKey refuses a dotted key left of "=" and says how to write it. It reads every name, which the length of a
// line bounds, and marks the value, so the rest of the statement gives no finding of its own. The message names no
// key: a key from the file could be a pasted secret.
func (p *parser) dottedKey(pos Pos) *Error {
	for p.peekIs('.') {
		p.off++
		p.skipSpace()
		if _, _, err := p.simpleKey("a key after the dot"); err != nil {
			return err
		}
		p.skipSpace()
	}
	if !p.peekIs('=') {
		return p.errAt(p.pos(), "expected = after the key. Write key = value on one line.")
	}
	p.off++
	p.skipSpace()
	p.markValue()
	return p.errAt(pos, "dotted key left of =. Write the last name of the key under a [table] header with the "+
		"names before it.")
}

// header reads a [table] or [[list]] header and makes its table the current one.
func (p *parser) header() *Error {
	pos := p.pos()
	p.cur = nil
	p.off++
	list := p.peekIs('[')
	if list {
		p.off++
	}
	path, err := p.headerPath()
	if err != nil {
		return err
	}
	if !p.peekIs(']') || list && !p.hasPrefix("]]") {
		if list {
			return p.errAt(p.pos(), "expected ]] at the end of the header.")
		}
		return p.errAt(p.pos(), "expected ] at the end of the header.")
	}
	p.off++
	if list {
		p.off++
	}
	p.count()
	t, err := p.openTable(path, list, pos)
	if err != nil {
		return err
	}
	if err := p.endOfLine(); err != nil {
		return err
	}
	p.cur = t
	return nil
}

// headerPath reads the dotted names of a header. TOML 1.0.0 permits whitespace around each name and dot.
func (p *parser) headerPath() ([]string, *Error) {
	var path []string
	for {
		p.skipSpace()
		k, pos, err := p.simpleKey("a table name")
		if err != nil {
			return nil, err
		}
		if len(path) == p.lim.depth {
			return nil, p.errAt(pos, "the header has more than %d names. Check the header against the config "+
				"reference.", p.lim.depth)
		}
		path = append(path, k)
		p.skipSpace()
		if !p.peekIs('.') {
			return path, nil
		}
		p.off++
	}
}
