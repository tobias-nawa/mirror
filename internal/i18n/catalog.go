// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package i18n holds the translated text of the web UIs and the terminal UI (decisions 0028 and 0035). The text
// comes from XLIFF 2.0 files, one per language, in the folder text/ inside the binary; LoadEmbedded reads them, and
// Load reads the files of any folder, for the tests. English is the source language and the fallback.
//
// Texts are plain text. The package does no HTML escaping: html/template escapes the text where the caller puts it
// into a page, and the terminal UI cleans it before drawing.
package i18n

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"
)

// keyKind says whether a key is a plain text or a pair of plural forms.
type keyKind uint8

const (
	kindNone keyKind = iota
	kindPlain
	kindPlural
)

// The plural categories of English and German (see pluralCategory). A plural key "files" is stored as the units
// "files:one" and "files:other".
var pluralCategories = []string{"one", "other"}

// Catalog is the translated text of all languages. It is read-only after Load and safe for concurrent use when the
// report function is.
type Catalog struct {
	report func(error)
	kinds  map[string]keyKind
	text   [numTags]map[string]message
}

// Load reads every file of fsys's root folder. The folder holds only *.xlf files: one English source file without
// trgLang and without <target>, and at most one file per other language. Load returns an error that names the file
// and the unit when a file is broken, too large, or outside the supported subset, when a unit of a target file is not
// in the source file or has another source text, or when a target has other placeholders than its source. A unit
// without a target is untranslated: lookups fall back to English for it, and Missing lists it.
//
// report receives every programming error of a later lookup: an unknown key, a plural key used as a plain one, a
// missing argument. Production code logs it; a test fails on it.
func Load(fsys fs.FS, report func(error)) (*Catalog, error) {
	if report == nil {
		return nil, errors.New("i18n: Load needs a report function for lookup errors")
	}
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, fmt.Errorf("i18n: cannot list the language files: %w", err)
	}
	if len(entries) > int(numTags) {
		return nil, fmt.Errorf("i18n: %d files, but there are only %d languages; keep one file per language",
			len(entries), numTags)
	}
	docs := make([]document, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || path.Ext(e.Name()) != ".xlf" {
			return nil, fmt.Errorf("i18n: %s: not an XLIFF file; the folder holds only *.xlf files", e.Name())
		}
		data, err := readLimited(fsys, e.Name())
		if err != nil {
			return nil, err
		}
		doc, err := parseDocument(e.Name(), data)
		if err != nil {
			return nil, err
		}
		docs = append(docs, doc)
	}
	return build(docs, report)
}

func readLimited(fsys fs.FS, name string) ([]byte, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, fmt.Errorf("i18n: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("i18n: %s: %w", name, err)
	}
	if len(data) > maxFileSize {
		return nil, fmt.Errorf("i18n: %s: the file is larger than %d bytes", name, maxFileSize)
	}
	return data, nil
}

func build(docs []document, report func(error)) (*Catalog, error) {
	src, targets, err := splitDocs(docs)
	if err != nil {
		return nil, err
	}
	kinds, err := keyKinds(src)
	if err != nil {
		return nil, err
	}
	c := &Catalog{report: report, kinds: kinds}
	c.text[English] = map[string]message{}
	for _, u := range src.units {
		c.text[English][u.id] = u.source
	}
	for _, t := range targets {
		if c.text[t.target], err = checkTarget(c.text[English], kinds, t); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// splitDocs finds the one English source file and the target files, one per language.
func splitDocs(docs []document) (document, []document, error) {
	var src *document
	var targets []document
	seen := map[Tag]string{}
	for i, d := range docs {
		if !d.hasTrg {
			if src != nil {
				return document{}, nil, fmt.Errorf("i18n: %s and %s both have no trgLang; "+
					"only the English source file has none", src.name, d.name)
			}
			src = &docs[i]
			continue
		}
		if other, ok := seen[d.target]; ok {
			return document{}, nil, fmt.Errorf("i18n: %s and %s both have trgLang %q; keep one file per language",
				other, d.name, d.target)
		}
		seen[d.target] = d.name
		targets = append(targets, d)
	}
	if src == nil {
		return document{}, nil, errors.New("i18n: no English source file; add one file without trgLang")
	}
	return *src, targets, nil
}

// keyKinds reads the keys of the source file. A unit id "base:one" or "base:other" is a plural form of the key
// "base"; both forms exist, and "base" is not a plain key at the same time.
func keyKinds(src document) (map[string]keyKind, error) {
	kinds := map[string]keyKind{}
	ids := map[string]bool{}
	for _, u := range src.units {
		ids[u.id] = true
		base, category, isPlural := strings.Cut(u.id, ":")
		kind := kindPlain
		if isPlural {
			if !slices.Contains(pluralCategories, category) {
				return nil, unitError(src.name, u.id, "plural form %q is not used by English or German; "+
					"use :one and :other", category)
			}
			kind = kindPlural
		}
		if old := kinds[base]; old != kindNone && old != kind {
			return nil, unitError(src.name, u.id, "key %q is a plain text and a plural at once", base)
		}
		kinds[base] = kind
	}
	for _, base := range slices.Sorted(maps.Keys(kinds)) {
		if kinds[base] != kindPlural {
			continue
		}
		for _, category := range pluralCategories {
			if id := base + ":" + category; !ids[id] {
				return nil, unitError(src.name, id, "is missing; a plural key has the forms :one and :other")
			}
		}
	}
	return kinds, nil
}

// checkTarget compares a target file with the English source and returns its translated texts.
func checkTarget(english map[string]message, kinds map[string]keyKind, t document) (map[string]message, error) {
	out := map[string]message{}
	for _, u := range t.units {
		want, ok := english[u.id]
		if !ok {
			return nil, unitError(t.name, u.id, "is not in the English source file; remove it or add it there")
		}
		if !slices.Equal(u.source, want) {
			return nil, unitError(t.name, u.id, "the source text differs from the English source file; "+
				"copy the new source and translate it")
		}
		if !u.hasTarget {
			continue
		}
		if !slices.Equal(sortedNames(u.source), sortedNames(u.target)) {
			return nil, unitError(t.name, u.id, "the target has the placeholders %v, but the source has %v",
				sortedNames(u.target), sortedNames(u.source))
		}
		out[u.id] = u.target
	}
	for _, base := range slices.Sorted(maps.Keys(kinds)) {
		if kinds[base] != kindPlural {
			continue
		}
		_, one := out[base+":one"]
		_, other := out[base+":other"]
		if one != other {
			return nil, unitError(t.name, base, "only one plural form is translated; translate :one and :other")
		}
	}
	return out, nil
}

func unitError(file, id, format string, a ...any) error {
	return fmt.Errorf("i18n: %s: unit %q: %s", file, id, fmt.Sprintf(format, a...))
}

func sortedNames(m message) []string {
	names := placeholders(m)
	slices.Sort(names)
	return names
}

// validKey checks a unit id: lower case words of letters and digits joined by '.', '-', or '_', at most 128 bytes,
// with an optional plural suffix of lower case letters after ':'. The plural category itself is checked later.
func validKey(id string) bool {
	if len(id) > maxKeyLen {
		return false
	}
	base, category, isPlural := strings.Cut(id, ":")
	if isPlural && (category == "" || strings.Trim(category, "abcdefghijklmnopqrstuvwxyz") != "") {
		return false
	}
	words := strings.FieldsFunc(base, func(r rune) bool { return r == '.' || r == '-' || r == '_' })
	if base == "" || len(strings.Join(words, ".")) != len(base) {
		// An empty word: the id starts or ends with a separator, or has two in a row.
		return false
	}
	return strings.Trim(base, "abcdefghijklmnopqrstuvwxyz0123456789.-_") == ""
}

// validName checks a placeholder name: a lower case letter, then lower case letters, digits, or '_'; at most 32 bytes.
func validName(name string) bool {
	if name == "" || len(name) > maxNameLen || name[0] < 'a' || name[0] > 'z' {
		return false
	}
	return strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789_") == ""
}
