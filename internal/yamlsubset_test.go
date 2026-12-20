// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// This file is the reader of decision 0066: a strict subset of YAML for api/openapi.yaml, on the standard library,
// used by tests only. The subset: block maps and block lists indented by spaces; plain and double-quoted scalars;
// one-line lists of scalars in square brackets; comments. No anchor, alias, tag, block scalar, flow map,
// single-quoted scalar, or second document, and a key appears once per map. Anything else is an error, so the
// schema cannot use YAML that the tests do not read.

// yamlKind is the kind of a node.
type yamlKind int

const (
	yamlScalar yamlKind = iota
	yamlMap
	yamlList
)

// yamlNode is one node of a document. A map keeps the order of its keys.
type yamlNode struct {
	kind   yamlKind
	line   int
	keys   []string
	m      map[string]*yamlNode
	list   []*yamlNode
	text   string
	quoted bool
	// flow marks a list in square brackets.
	flow bool
}

// maxYAMLDepth bounds the nesting, so a hostile file cannot exhaust the stack of the reader.
const maxYAMLDepth = 64

type yamlLine struct {
	no     int
	indent int
	text   string
}

type yamlReader struct {
	lines []yamlLine
	pos   int
}

func yamlErr(no int, format string, args ...any) error {
	return fmt.Errorf("line %d: %s", no, fmt.Sprintf(format, args...))
}

// parseYAML reads a document of the subset.
func parseYAML(data []byte) (*yamlNode, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("the file is not UTF-8")
	}
	lines, err := yamlLines(string(data))
	if err != nil {
		return nil, err
	}
	if len(lines) == 0 {
		return nil, errors.New("the document is empty")
	}
	r := &yamlReader{lines: lines}
	if lines[0].indent != 0 {
		return nil, yamlErr(lines[0].no, "the document starts indented")
	}
	n, err := r.block(0, 0)
	if err != nil {
		return nil, err
	}
	if r.pos < len(r.lines) {
		return nil, yamlErr(r.lines[r.pos].no, "the indentation does not fit the block before")
	}
	return n, nil
}

// yamlLines splits s into lines without comments and blank lines, with the indent of each.
func yamlLines(s string) ([]yamlLine, error) {
	var out []yamlLine
	for i, raw := range strings.Split(s, "\n") {
		no := i + 1
		if strings.ContainsAny(raw, "\r\t") {
			return nil, yamlErr(no, "a tab or a carriage return is not in the subset")
		}
		text, err := stripComment(raw, no)
		if err != nil {
			return nil, err
		}
		trimmed := strings.TrimLeft(text, " ")
		if trimmed == "" {
			continue
		}
		if trimmed == "---" || trimmed == "..." || strings.HasPrefix(trimmed, "%") {
			return nil, yamlErr(no, "a second document or a directive is not in the subset")
		}
		out = append(out, yamlLine{no: no, indent: len(text) - len(trimmed), text: strings.TrimRight(trimmed, " ")})
	}
	return out, nil
}

// stripComment removes a comment: a # at the start of the line or after a space, outside a double-quoted scalar.
func stripComment(line string, no int) (string, error) {
	inQuote := false
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case inQuote && c == '\\':
			i++
		case c == '"':
			inQuote = !inQuote
		case !inQuote && c == '#' && (i == 0 || line[i-1] == ' '):
			return line[:i], nil
		}
	}
	if inQuote {
		return "", yamlErr(no, "a double-quoted scalar is not closed on its line")
	}
	return line, nil
}

// block reads the map or list whose lines start at indent.
func (r *yamlReader) block(indent, depth int) (*yamlNode, error) {
	if depth > maxYAMLDepth {
		return nil, yamlErr(r.lines[r.pos].no, "the nesting is deeper than %d", maxYAMLDepth)
	}
	l := r.lines[r.pos]
	if l.text == "-" || strings.HasPrefix(l.text, "- ") {
		return r.list(indent, depth)
	}
	return r.mapping(indent, depth)
}

func (r *yamlReader) list(indent, depth int) (*yamlNode, error) {
	n := &yamlNode{kind: yamlList, line: r.lines[r.pos].no}
	for r.pos < len(r.lines) && r.lines[r.pos].indent == indent {
		l := r.lines[r.pos]
		item, ok := strings.CutPrefix(l.text, "- ")
		if !ok {
			return nil, yamlErr(l.no, "a list item starts with \"- \"; an empty item is not in the subset")
		}
		item = strings.TrimLeft(item, " ")
		var child *yamlNode
		var err error
		if _, _, isMap, kerr := splitKey(item, l.no); kerr != nil {
			return nil, kerr
		} else if isMap {
			// The item is a map whose first key is on the line of the dash: read it as if the dash were spaces.
			inner := indent + len(l.text) - len(item)
			r.lines[r.pos] = yamlLine{no: l.no, indent: inner, text: item}
			child, err = r.mapping(inner, depth+1)
		} else {
			r.pos++
			child, err = scalarOrFlow(item, l.no)
		}
		if err != nil {
			return nil, err
		}
		n.list = append(n.list, child)
	}
	return n, nil
}

func (r *yamlReader) mapping(indent, depth int) (*yamlNode, error) {
	n := &yamlNode{kind: yamlMap, line: r.lines[r.pos].no, m: map[string]*yamlNode{}}
	for r.pos < len(r.lines) && r.lines[r.pos].indent == indent {
		l := r.lines[r.pos]
		key, rest, isMap, err := splitKey(l.text, l.no)
		if err != nil {
			return nil, err
		}
		if !isMap {
			return nil, yamlErr(l.no, "expected key: value in a map")
		}
		if _, dup := n.m[key]; dup {
			return nil, yamlErr(l.no, "the key %q is there twice", key)
		}
		r.pos++
		var child *yamlNode
		switch {
		case rest != "":
			child, err = scalarOrFlow(rest, l.no)
		case r.pos < len(r.lines) && r.lines[r.pos].indent > indent:
			child, err = r.block(r.lines[r.pos].indent, depth+1)
		default:
			return nil, yamlErr(l.no, "the key %q has no value; an empty value is not in the subset", key)
		}
		if err != nil {
			return nil, err
		}
		n.keys = append(n.keys, key)
		n.m[key] = child
	}
	if r.pos < len(r.lines) && r.lines[r.pos].indent > indent {
		return nil, yamlErr(r.lines[r.pos].no, "the line is indented deeper than the map")
	}
	return n, nil
}

// splitKey splits "key: value" or "key:". isMap is false for a line without a key.
func splitKey(text string, no int) (key, rest string, isMap bool, err error) {
	if strings.HasPrefix(text, `"`) {
		end, err := quotedEnd(text, no)
		if err != nil {
			return "", "", false, err
		}
		after := text[end:]
		if after != ":" && !strings.HasPrefix(after, ": ") {
			return "", "", false, nil
		}
		k, err := unquote(text[:end], no)
		return k, strings.TrimLeft(strings.TrimPrefix(after, ":"), " "), true, err
	}
	i := strings.Index(text, ": ")
	switch {
	case strings.HasSuffix(text, ":") && (i < 0 || i == len(text)-2):
		key = strings.TrimSuffix(text, ":")
	case i >= 0:
		key, rest = text[:i], strings.TrimLeft(text[i+2:], " ")
	default:
		return "", "", false, nil
	}
	if strings.HasPrefix(key, "[") {
		return "", "", false, nil
	}
	if err := checkPlain(key, no); err != nil || strings.HasSuffix(key, ":") {
		return "", "", false, yamlErr(no, "the key %q is not a plain key of the subset", key)
	}
	return key, rest, true, nil
}

// scalarOrFlow reads a scalar or a one-line list of scalars.
func scalarOrFlow(s string, no int) (*yamlNode, error) {
	if !strings.HasPrefix(s, "[") {
		return scalar(s, no)
	}
	if !strings.HasSuffix(s, "]") {
		return nil, yamlErr(no, "a list in square brackets ends on its line")
	}
	n := &yamlNode{kind: yamlList, line: no, flow: true}
	body := strings.TrimSpace(s[1 : len(s)-1])
	for body != "" {
		var item string
		if strings.HasPrefix(body, `"`) {
			end, err := quotedEnd(body, no)
			if err != nil {
				return nil, err
			}
			item, body = body[:end], strings.TrimLeft(body[end:], " ")
		} else {
			i := strings.IndexByte(body, ',')
			if i < 0 {
				i = len(body)
			}
			item, body = strings.TrimRight(body[:i], " "), body[i:]
		}
		if !strings.HasPrefix(item, `"`) && strings.ContainsAny(item, "[]{}") {
			return nil, yamlErr(no, "a list or a map inside a list in square brackets is not in the subset")
		}
		v, err := scalar(item, no)
		if err != nil {
			return nil, err
		}
		n.list = append(n.list, v)
		if body == "" {
			break
		}
		next, ok := strings.CutPrefix(body, ",")
		if !ok || strings.TrimSpace(next) == "" {
			return nil, yamlErr(no, "the items of a list in square brackets are separated by commas")
		}
		body = strings.TrimLeft(next, " ")
	}
	return n, nil
}

func scalar(s string, no int) (*yamlNode, error) {
	if strings.HasPrefix(s, `"`) {
		end, err := quotedEnd(s, no)
		if err != nil {
			return nil, err
		}
		if end != len(s) {
			return nil, yamlErr(no, "text after a double-quoted scalar")
		}
		v, err := unquote(s, no)
		return &yamlNode{kind: yamlScalar, line: no, text: v, quoted: true}, err
	}
	if err := checkPlain(s, no); err != nil {
		return nil, err
	}
	return &yamlNode{kind: yamlScalar, line: no, text: s}, nil
}

// checkPlain refuses a plain scalar that YAML would read as something else: an indicator at the start, ": " or " #"
// inside, or a colon at the end. A double quote inside one is refused too, so a quote always starts or ends a
// double-quoted scalar.
func checkPlain(s string, no int) error {
	switch {
	case s == "" || s != strings.Trim(s, " "):
		return yamlErr(no, "a plain scalar that is empty or starts or ends with a space is not in the subset")
	case strings.ContainsAny(s[:1], "-?:,[]{}#&*!|>'\"%@`") && !(s[0] == '-' && len(s) > 1 && s[1] != ' '):
		return yamlErr(no, "the plain scalar %q starts with an indicator that the subset does not read", s)
	case strings.Contains(s, ": ") || strings.Contains(s, " #") || strings.HasSuffix(s, ":") ||
		strings.Contains(s, `"`):
		return yamlErr(no, "the plain scalar %q needs double quotes", s)
	}
	return nil
}

// quotedEnd returns the index after the closing quote of the double-quoted scalar at the start of s.
func quotedEnd(s string, no int) (int, error) {
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return i + 1, nil
		}
	}
	return 0, yamlErr(no, "a double-quoted scalar is not closed")
}

// unquote decodes a double-quoted scalar with the escapes of JSON, which YAML shares.
func unquote(q string, no int) (string, error) {
	var b strings.Builder
	body := q[1 : len(q)-1]
	for i := 0; i < len(body); i++ {
		c := body[i]
		if c != '\\' {
			b.WriteByte(c)
			continue
		}
		if i+1 >= len(body) {
			return "", yamlErr(no, "an escape at the end of a scalar")
		}
		i++
		switch e := body[i]; e {
		case '"', '\\', '/':
			b.WriteByte(e)
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case 'u':
			if i+5 > len(body) {
				return "", yamlErr(no, "a \\u escape needs four hex digits")
			}
			v, err := strconv.ParseUint(body[i+1:i+5], 16, 16)
			if err != nil || v > 0xffff {
				return "", yamlErr(no, "a \\u escape needs four hex digits")
			}
			b.WriteRune(rune(v))
			i += 4
		default:
			return "", yamlErr(no, "the escape \\%c is not in the subset", e)
		}
	}
	return b.String(), nil
}
