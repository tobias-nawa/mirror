// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package i18n

import (
	"embed"
	"io/fs"
)

// text holds the translation files of the UIs: en.xlf, the source, and one file per other language
// (docs/concepts/13-languages.md, "The files").
//
//go:embed text/*.xlf
var text embed.FS

// LoadEmbedded reads the translation files that are part of the binary. mirror serve calls it at start, and a file
// that Load refuses stops the start.
func LoadEmbedded(report func(error)) (*Catalog, error) {
	sub, err := fs.Sub(text, "text")
	if err != nil {
		return nil, err
	}
	return Load(sub, report)
}

// Tags returns the languages of the UI, English first.
func Tags() []Tag {
	out := make([]Tag, 0, numTags)
	for t := English; t < numTags; t++ {
		out = append(out, t)
	}
	return out
}

// Text is the catalog in one language, for a renderer of pages.
type Text struct {
	c   *Catalog
	tag Tag
}

// In returns the text of the catalog in lang.
func (c *Catalog) In(lang Tag) Text { return Text{c: c, tag: lang} }

// Lang returns the BCP 47 tag of the language.
func (t Text) Lang() string { return t.tag.String() }

// Name returns the name of the language in that language.
func (t Text) Name() string { return t.tag.Name() }

// T returns the text of a plain key, as Catalog.T does.
func (t Text) T(key string, args map[string]string) string { return t.c.T(t.tag, key, args) }

// Choose picks the language of a page after the login (docs/concepts/13-languages.md, "How the language is
// chosen"): the choice stored in the user record when it is exactly the tag of a language, else the header
// Accept-Language. A stored value of "", "browser", or anything the code does not accept counts as browser. It
// reports whether the header decided, for Vary.
func Choose(stored, header string) (Tag, bool) {
	if t, ok := ParseTag(stored); ok && t.String() == stored {
		return t, false
	}
	return Match(header), true
}
