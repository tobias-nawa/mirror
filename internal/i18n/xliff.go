// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package i18n

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode"
)

// The reader accepts a small subset of XLIFF 2.0 core
// (https://docs.oasis-open.org/xliff/xliff-core/v2.0/xliff-core-v2.0.html) and refuses everything else:
//
//	<xliff version="2.0" srcLang="en" [trgLang="de"]>   one <file>
//	  <file id="...">                                    one or more <unit>
//	    <unit id="key">                                  one <segment>
//	      <segment [id="..."] [state="..."]>             one <source>, then at most one <target>
//	        <source>text and <ph id="name"/></source>
//	        <target>text and <ph id="name"/></target>
//
// Placeholders are XLIFF <ph id="name"/> elements, not braces in the text, because translation tools show a <ph> as
// a protected code that the translator can move but not edit or misspell, and the reader checks them as elements
// instead of parsing them out of the text.
const (
	nsXLIFF = "urn:oasis:names:tc:xliff:document:2.0" // section 1.1.3
	nsXML   = "http://www.w3.org/XML/1998/namespace"  // the namespace of xml:lang

	// The files are our own, but they are parsed with limits like every other input (decision 0028). A UI has a few
	// hundred texts of under 200 bytes each; the limits are ten times above that.
	maxFileSize     = 1 << 20
	maxUnits        = 5000
	maxTextLen      = 4096
	maxPlaceholders = 16
	maxKeyLen       = 128
	maxNameLen      = 32
)

// segmentStates are the values of the state attribute of <segment> (section 4.3.1.31). Translation tools write it.
var segmentStates = []string{"initial", "translated", "reviewed", "final"}

// part is a piece of a text: literal text, or a placeholder when name is set.
type part struct {
	text string
	name string
}

// message is the text of one unit in one language.
type message []part

// unit is one <unit> of a file.
type unit struct {
	id        string
	source    message
	target    message
	hasTarget bool
}

// document is one parsed file.
type document struct {
	name   string
	target Tag // the language of the <target> texts, valid when hasTrg is set
	hasTrg bool
	units  []unit
}

// parser reads one file token by token, so that every element and attribute outside the subset is refused.
type parser struct {
	d       *xml.Decoder
	doc     document
	unit    string // id of the unit being read, for error messages
	started bool
}

func parseDocument(name string, data []byte) (document, error) {
	p := &parser{d: xml.NewDecoder(bytes.NewReader(data)), doc: document{name: name}}
	if err := p.parseRoot(); err != nil {
		return document{}, err
	}
	return p.doc, nil
}

func (p *parser) parseRoot() error {
	root, err := p.expectStart("xliff")
	if err != nil {
		return err
	}
	if err := p.rootAttrs(root); err != nil {
		return err
	}
	file, err := p.expectStart("file")
	if err != nil {
		return err
	}
	if v, err := p.attrs(file, "id"); err != nil {
		return err
	} else if v["id"] == "" {
		return p.fail("<file> has no id attribute; add id=\"ui\"")
	}
	if err := p.parseUnits(); err != nil {
		return err
	}
	if err := p.expectEnd("xliff"); err != nil {
		return err
	}
	if _, err := p.next(); !errors.Is(err, io.EOF) {
		return p.fail("content after </xliff>; a file holds one <xliff> element with one <file>")
	}
	return nil
}

func (p *parser) rootAttrs(root xml.StartElement) error {
	v, err := p.attrs(root, "version", "srcLang", "trgLang")
	if err != nil {
		return err
	}
	if v["version"] != "2.0" {
		return p.fail("version %q is not supported; use version=\"2.0\"", v["version"])
	}
	if v["srcLang"] != tagNames[English] {
		return p.fail("srcLang %q is not supported; the source language is en", v["srcLang"])
	}
	trg, ok := v["trgLang"]
	if !ok {
		return nil
	}
	for t := German; t < numTags; t++ {
		if trg == tagNames[t] {
			p.doc.target, p.doc.hasTrg = t, true
			return nil
		}
	}
	return p.fail("trgLang %q is not supported; use one of %s", trg, strings.Join(tagNames[German:], ", "))
}

func (p *parser) parseUnits() error {
	seen := map[string]bool{}
	for {
		tok, err := p.next()
		if err != nil {
			return p.wrap(err)
		}
		if _, ok := tok.(xml.EndElement); ok {
			if len(p.doc.units) == 0 {
				return p.fail("<file> has no <unit>")
			}
			return nil
		}
		start := tok.(xml.StartElement)
		if !isElem(start.Name, "unit") {
			return p.fail("element %s is not supported here; only <unit> is", label(start.Name))
		}
		u, err := p.parseUnit(start)
		if err != nil {
			return err
		}
		if seen[u.id] {
			return p.fail("unit id %q is used twice; every unit id is unique", u.id)
		}
		if len(p.doc.units) == maxUnits {
			return p.fail("more than %d units", maxUnits)
		}
		seen[u.id] = true
		p.doc.units = append(p.doc.units, u)
	}
}

func (p *parser) parseUnit(start xml.StartElement) (unit, error) {
	v, err := p.attrs(start, "id")
	if err != nil {
		return unit{}, err
	}
	u := unit{id: v["id"]}
	if !validKey(u.id) {
		return unit{}, p.fail("unit id %q is not a valid key; use lower case words joined by '.', '-', or '_', "+
			"with an optional :one or :other", u.id)
	}
	p.unit = u.id
	defer func() { p.unit = "" }()
	seg, err := p.expectStart("segment")
	if err != nil {
		return unit{}, err
	}
	if err := p.segmentAttrs(seg); err != nil {
		return unit{}, err
	}
	if err := p.parseSegment(&u); err != nil {
		return unit{}, err
	}
	if err := p.expectEnd("unit"); err != nil {
		return unit{}, err
	}
	return u, nil
}

func (p *parser) segmentAttrs(seg xml.StartElement) error {
	v, err := p.attrs(seg, "id", "state")
	if err != nil {
		return err
	}
	if state, ok := v["state"]; ok && !slices.Contains(segmentStates, state) {
		return p.fail("segment state %q is not one of %s", state, strings.Join(segmentStates, ", "))
	}
	return nil
}

func (p *parser) parseSegment(u *unit) error {
	src, err := p.expectStart("source")
	if err != nil {
		return err
	}
	if u.source, err = p.text(src, tagNames[English]); err != nil {
		return err
	}
	tok, err := p.next()
	if err != nil {
		return p.wrap(err)
	}
	start, ok := tok.(xml.StartElement)
	if !ok {
		return nil
	}
	if !isElem(start.Name, "target") {
		return p.fail("element %s is not supported here; only <target> is", label(start.Name))
	}
	if !p.doc.hasTrg {
		return p.fail("has a <target>, but the file has no trgLang; add trgLang to <xliff>")
	}
	if u.target, err = p.text(start, p.doc.target.String()); err != nil {
		return err
	}
	u.hasTarget = true
	return p.expectEnd("segment")
}

// text reads the content of <source> or <target>: character data and empty <ph id="name"/> elements.
func (p *parser) text(start xml.StartElement, lang string) (message, error) {
	v, err := p.attrs(start, "xml:lang")
	if err != nil {
		return nil, err
	}
	if l, ok := v["xml:lang"]; ok && l != lang {
		return nil, p.fail("<%s> has xml:lang %q, but the file says %q", start.Name.Local, l, lang)
	}
	var m message
	size := 0
	for {
		tok, err := p.d.Token()
		if err != nil {
			return nil, p.wrap(err)
		}
		switch t := tok.(type) {
		case xml.CharData:
			size += len(t)
			if size > maxTextLen {
				return nil, p.fail("<%s> is longer than %d bytes", start.Name.Local, maxTextLen)
			}
			if m, err = p.appendText(m, string(t)); err != nil {
				return nil, err
			}
		case xml.StartElement:
			if m, err = p.appendPlaceholder(m, t); err != nil {
				return nil, err
			}
		case xml.EndElement:
			if isBlank(m) {
				return nil, p.fail("<%s> is empty", start.Name.Local)
			}
			return m, nil
		default:
			return nil, p.fail("<%s> holds a comment or a processing instruction; only text and <ph> are allowed",
				start.Name.Local)
		}
	}
}

func (p *parser) appendText(m message, s string) (message, error) {
	for _, r := range s {
		if (unicode.IsControl(r) && r != '\n' && r != '\t') || unicode.Is(unicode.Cf, r) {
			// Format characters (bidi controls, zero-width characters) hide or reorder text for a reviewer.
			return nil, p.fail("text has the invisible character %U; remove it", r)
		}
	}
	if n := len(m); n > 0 && m[n-1].name == "" {
		m[n-1].text += s
		return m, nil
	}
	return append(m, part{text: s}), nil
}

func (p *parser) appendPlaceholder(m message, el xml.StartElement) (message, error) {
	if !isElem(el.Name, "ph") {
		return nil, p.fail("element %s is not supported in text; only <ph id=\"name\"/> is", label(el.Name))
	}
	v, err := p.attrs(el, "id")
	if err != nil {
		return nil, err
	}
	name := v["id"]
	if !validName(name) {
		return nil, p.fail("placeholder id %q is not valid; use lower case letters, digits, and '_'", name)
	}
	tok, err := p.d.Token()
	if err != nil {
		return nil, p.wrap(err)
	}
	if _, ok := tok.(xml.EndElement); !ok {
		return nil, p.fail("<ph id=%q> has content; a placeholder is empty: <ph id=%q/>", name, name)
	}
	if slices.Contains(placeholders(m), name) {
		return nil, p.fail("placeholder %q is used twice in one text", name)
	}
	if len(placeholders(m)) == maxPlaceholders {
		return nil, p.fail("more than %d placeholders in one text", maxPlaceholders)
	}
	return append(m, part{name: name}), nil
}

// next returns the next start or end tag. It skips comments and white space between elements, and the XML
// declaration at the start; it refuses text, DOCTYPE and other directives, and processing instructions.
func (p *parser) next() (xml.Token, error) {
	for {
		tok, err := p.d.Token()
		if err != nil {
			return nil, err
		}
		first := !p.started
		p.started = true
		switch t := tok.(type) {
		case xml.StartElement, xml.EndElement:
			return t, nil
		case xml.Comment:
		case xml.CharData:
			if len(bytes.TrimLeft(t, " \t\r\n")) != 0 {
				return nil, p.fail("text outside of <source> and <target>")
			}
		case xml.ProcInst:
			if !first || t.Target != "xml" {
				return nil, p.fail("processing instruction <?%s?> is not allowed", t.Target)
			}
		default:
			return nil, p.fail("DOCTYPE and other directives are not allowed")
		}
	}
}

func (p *parser) expectStart(local string) (xml.StartElement, error) {
	tok, err := p.next()
	if errors.Is(err, io.EOF) {
		return xml.StartElement{}, p.fail("<%s> is missing", local)
	}
	if err != nil {
		return xml.StartElement{}, p.wrap(err)
	}
	start, ok := tok.(xml.StartElement)
	if !ok {
		return xml.StartElement{}, p.fail("<%s> is missing", local)
	}
	if !isElem(start.Name, local) {
		return xml.StartElement{}, p.fail("element %s is not supported here; want <%s xmlns=%q>",
			label(start.Name), local, nsXLIFF)
	}
	return start, nil
}

func (p *parser) expectEnd(local string) error {
	tok, err := p.next()
	if err != nil {
		return p.wrap(err)
	}
	if start, ok := tok.(xml.StartElement); ok {
		return p.fail("element %s is not supported here; </%s> must follow", label(start.Name), local)
	}
	return nil
}

// attrs returns the values of the allowed attributes of an element and refuses any other attribute. Namespace
// declarations are allowed. The name of an attribute in the xml namespace is returned as "xml:<name>".
func (p *parser) attrs(el xml.StartElement, allowed ...string) (map[string]string, error) {
	v := map[string]string{}
	for _, a := range el.Attr {
		if a.Name.Space == "xmlns" || (a.Name.Space == "" && a.Name.Local == "xmlns") {
			continue
		}
		key := a.Name.Local
		if a.Name.Space == nsXML {
			key = "xml:" + key
		} else if a.Name.Space != "" {
			key = a.Name.Space + ":" + key
		}
		if !slices.Contains(allowed, key) {
			return nil, p.fail("attribute %q is not supported on <%s>", key, el.Name.Local)
		}
		v[key] = a.Value
	}
	return v, nil
}

func (p *parser) fail(format string, a ...any) error {
	return p.wrap(fmt.Errorf(format, a...))
}

func (p *parser) wrap(err error) error {
	if p.unit != "" {
		return fmt.Errorf("i18n: %s: unit %q: %w", p.doc.name, p.unit, err)
	}
	return fmt.Errorf("i18n: %s: %w", p.doc.name, err)
}

// label names an element for an error message, with its namespace when that is not the XLIFF one.
func label(n xml.Name) string {
	if n.Space == nsXLIFF {
		return "<" + n.Local + ">"
	}
	return fmt.Sprintf("<%s xmlns=%q>", n.Local, n.Space)
}

func isElem(n xml.Name, local string) bool {
	return n.Space == nsXLIFF && n.Local == local
}

func isBlank(m message) bool {
	for _, pt := range m {
		if pt.name != "" || strings.TrimSpace(pt.text) != "" {
			return false
		}
	}
	return true
}

// placeholders returns the names of the placeholders of a message in order.
func placeholders(m message) []string {
	var names []string
	for _, pt := range m {
		if pt.name != "" {
			names = append(names, pt.name)
		}
	}
	return names
}
