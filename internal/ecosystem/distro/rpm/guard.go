// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package rpm

import (
	"encoding/xml"
	"io"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// Limits on the XML of a package list, all starting values. encoding/xml holds one token in memory, keeps a stack
// of open elements, and DecodeElement collects the text of a field; each limit bounds one of these.
const (
	// maxRun bounds the bytes between two "<", and so one text or one tag. A description of Fedora 44 has at most
	// a few KB (read on 2026-12-21).
	maxRun = 1 << 20
	// maxDepth bounds the open elements. The deepest path of the primary schema has 5 elements
	// (metadata, package, format, rpm:provides, rpm:entry; createrepo_c(8)).
	maxDepth = 64
	// maxPackageText bounds the text and the attributes inside one package element, which DecodeElement may
	// collect into one field or one list of attributes.
	maxPackageText = 4 << 20
	// attrCost is what one attribute counts against maxPackageText besides its bytes: the size of an xml.Attr on a
	// 64-bit system, so a package of many empty attributes is bounded too.
	attrCost = 64
)

var (
	errRun = ecosystem.Errorf(ecosystem.CodeSizeLimit, "the package list has a text or a tag longer than %d bytes",
		maxRun)
	errMarkup = ecosystem.Errorf(ecosystem.CodeUpstreamUnavailable,
		"the package list has a comment, a CDATA section, a document type, or a processing instruction")
	errDepth       = ecosystem.Errorf(ecosystem.CodeSizeLimit, "the package list nests more than %d elements", maxDepth)
	errPackageText = ecosystem.Errorf(ecosystem.CodeSizeLimit,
		"a package of the package list has more than %d bytes of text and attributes", maxPackageText)
	errLocations = ecosystem.Errorf(ecosystem.CodeUpstreamUnavailable,
		"a package of the package list has more than one location")
)

// runGuard fails a read when more than maxRun bytes follow each other without a "<", or when the stream has
// markup that a package list does not need and that can hold a "<" in its text: a comment, a CDATA section, or a
// document type ("<!"), and a processing instruction ("<?") after the XML declaration at offset 0. Without "<!"
// and "<?", no "<" can be inside a text or a tag, so the bound holds for every token.
type runGuard struct {
	r       io.Reader
	run     int
	off     int64
	afterLT bool
}

func (g *runGuard) Read(p []byte) (int, error) {
	n, err := g.r.Read(p)
	for i, c := range p[:n] {
		if g.afterLT {
			g.afterLT = false
			if c == '!' || c == '?' && g.off+int64(i) != 1 {
				return 0, errMarkup
			}
		}
		if c == '<' {
			g.run, g.afterLT = 0, true
			continue
		}
		g.run++
		if g.run > maxRun {
			return 0, errRun
		}
	}
	g.off += int64(n)
	return n, err
}

// tokenLimiter passes the tokens of d on and fails at more than maxDepth open elements, at more than
// maxPackageText bytes of text and attributes below one element at depth 2, a package, or at a second location
// element in one package. DecodeElement adds the attributes of every location element to one list, so a repeated
// location would grow it past the bound of a single element.
type tokenLimiter struct {
	d         *xml.Decoder
	depth     int
	text      int
	locations int
}

func (l *tokenLimiter) Token() (xml.Token, error) {
	tok, err := l.d.Token()
	switch t := tok.(type) {
	case xml.StartElement:
		l.depth++
		if l.depth > maxDepth {
			return nil, errDepth
		}
		if l.depth == 2 {
			l.text, l.locations = 0, 0
		}
		if l.depth == 3 && t.Name.Local == "location" {
			if l.locations++; l.locations > 1 {
				return nil, errLocations
			}
		}
		for _, a := range t.Attr {
			l.text += len(a.Name.Space) + len(a.Name.Local) + len(a.Value) + attrCost
		}
		if l.text > maxPackageText {
			return nil, errPackageText
		}
	case xml.EndElement:
		l.depth--
	case xml.CharData:
		l.text += len(t)
		if l.text > maxPackageText {
			return nil, errPackageText
		}
	}
	return tok, err
}
