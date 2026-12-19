// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package i18n

import (
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
)

// refusal is a broken English source file and the error that Load returns for it.
type refusal struct {
	name    string
	data    string
	wantErr string
}

func runRefusals(t *testing.T, tests []refusal) {
	t.Helper()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wantLoadError(t, fstest.MapFS{"en.xlf": raw(tt.data)}, "en.xlf", tt.wantErr)
		})
	}
}

const srcHead = `<xliff xmlns="urn:oasis:names:tc:xliff:document:2.0" version="2.0" srcLang="en">`

var okUnit = src("a", "A")

func inFile(units string) string { return srcHead + `<file id="ui">` + units + `</file></xliff>` }

// TestLoadRefusesDocument covers the refusals of the reader above the level of a unit.
func TestLoadRefusesDocument(t *testing.T) {
	runRefusals(t, []refusal{
		{"empty file", "", "<xliff> is missing"},
		{"not well-formed", srcHead + `<file id="ui">`, "XML syntax error"},
		{"mismatched tags", srcHead + `<file id="ui">` + okUnit + `</xliff></file>`, "XML syntax error"},
		{"unknown entity", inFile(src("a", "A &bogus;")), "XML syntax error"},
		{"illegal character", inFile(src("a", "A \x01")), "XML syntax error"},
		{"other encoding", `<?xml version="1.0" encoding="ISO-8859-1"?>` + inFile(okUnit), "ISO-8859-1"},
		{"DOCTYPE", `<!DOCTYPE xliff [<!ENTITY x "y">]>` + inFile(okUnit), "DOCTYPE"},
		{"processing instruction", `<?php x?>` + inFile(okUnit), "<?php?> is not allowed"},
		{"late XML declaration", `<!-- c -->` + `<?xml version="1.0"?>` + inFile(okUnit), "<?xml?> is not allowed"},
		{"text before the root", "x" + inFile(okUnit), "text outside of <source> and <target>"},
		{"text between units", inFile(okUnit + "x"), "text outside"},
		{"second root", inFile(okUnit) + srcHead + `</xliff>`, "content after </xliff>"},
		{"XLIFF 1.2 namespace", strings.Replace(inFile(okUnit), "document:2.0", "document:1.2", 1),
			`element <xliff xmlns="urn:oasis:names:tc:xliff:document:1.2">`},
		{"no namespace", strings.Replace(inFile(okUnit), ` xmlns="urn:oasis:names:tc:xliff:document:2.0"`, "", 1),
			`element <xliff xmlns="">`},
		{"version 2.1", strings.Replace(inFile(okUnit), `version="2.0"`, `version="2.1"`, 1), `version "2.1"`},
		{"no version", strings.Replace(inFile(okUnit), `version="2.0"`, ``, 1), `version ""`},
		{"srcLang de", strings.Replace(inFile(okUnit), `srcLang="en"`, `srcLang="de"`, 1), `srcLang "de"`},
		{"srcLang en-US", strings.Replace(inFile(okUnit), `srcLang="en"`, `srcLang="en-US"`, 1), `srcLang "en-US"`},
		{"trgLang fr", strings.Replace(inFile(okUnit), `srcLang="en"`, `srcLang="en" trgLang="fr"`, 1), `trgLang "fr"`},
		{"trgLang en", strings.Replace(inFile(okUnit), `srcLang="en"`, `srcLang="en" trgLang="en"`, 1), `trgLang "en"`},
		{"trgLang de-AT", strings.Replace(inFile(okUnit), `srcLang="en"`, `srcLang="en" trgLang="de-AT"`, 1),
			`trgLang "de-AT"`},
		{"unknown root attribute", strings.Replace(inFile(okUnit), `srcLang="en"`, `srcLang="en" xml:space="x"`, 1),
			`attribute "xml:space" is not supported on <xliff>`},
		{"foreign attribute", strings.Replace(inFile(okUnit), `<file id="ui">`, `<file id="ui" xmlns:x="u" x:y="1">`, 1),
			`attribute "u:y" is not supported on <file>`},
		{"no file", srcHead + `</xliff>`, "<file> is missing"},
		{"ends after source", srcHead + `<file id="ui"><unit id="a"><segment><source>A</source>`, "XML syntax error"},
		{"ends after segment", srcHead + `<file id="ui"><unit id="a"><segment><source>A</source></segment>`,
			"XML syntax error"},
		{"ends in placeholder", srcHead + `<file id="ui"><unit id="a"><segment><source><ph id="n">`, "XML syntax error"},
		{"file without id", srcHead + `<file>` + okUnit + `</file></xliff>`, "<file> has no id"},
		{"file without units", inFile(""), "<file> has no <unit>"},
		{"two files", srcHead + `<file id="a">` + okUnit + `</file><file id="b">` + okUnit + `</file></xliff>`,
			"element <file> is not supported here; </xliff> must follow"},
		{"notes", inFile(`<notes><note>x</note></notes>` + okUnit), "element <notes> is not supported here"},
		{"group", inFile(`<group id="g">` + okUnit + `</group>`), "element <group> is not supported here"},
		{"foreign element", inFile(`<x:unit xmlns:x="urn:x" id="a"/>`),
			`element <unit xmlns="urn:x"> is not supported here`},
		{"too many units", inFile(manyUnits(maxUnits + 1)), "more than 5000 units"},
	})
}

// TestLoadRefusesUnit covers the refusals of the reader inside a unit.
func TestLoadRefusesUnit(t *testing.T) {
	runRefusals(t, []refusal{
		{"unit attribute", inFile(`<unit id="a" name="n"><segment><source>A</source></segment></unit>`),
			`attribute "name" is not supported on <unit>`},
		{"duplicate unit", inFile(okUnit + okUnit), `unit id "a" is used twice`},
		{"unit without segment", inFile(`<unit id="a"></unit>`), `unit "a": <segment> is missing`},
		{"unit with notes", inFile(`<unit id="a"><notes/></unit>`), `unit "a": element <notes>`},
		{"two segments", inFile(`<unit id="a"><segment><source>A</source></segment><segment><source>B</source>` +
			`</segment></unit>`), `unit "a": element <segment> is not supported here; </unit> must follow`},
		{"ignorable", inFile(`<unit id="a"><ignorable><source> </source></ignorable></unit>`),
			`unit "a": element <ignorable>`},
		{"segment state", inFile(`<unit id="a"><segment state="done"><source>A</source></segment></unit>`),
			`segment state "done"`},
		{"segment attribute", inFile(`<unit id="a"><segment canResegment="no"><source>A</source></segment></unit>`),
			`attribute "canResegment"`},
		{"segment without source", inFile(`<unit id="a"><segment></segment></unit>`), `<source> is missing`},
		{"target first", inFile(`<unit id="a"><segment><target>A</target></segment></unit>`),
			`element <target> is not supported here; want <source`},
		{"element after source", inFile(`<unit id="a"><segment><source>A</source><note/></segment></unit>`),
			`unit "a": element <note> is not supported here; only <target> is`},
		{"target without trgLang", inFile(tr("a", "A", "B")), `unit "a": has a <target>, but the file has no trgLang`},
		{"source language", inFile(`<unit id="a"><segment><source xml:lang="de">A</source></segment></unit>`),
			`<source> has xml:lang "de", but the file says "en"`},
		{"source attribute", inFile(`<unit id="a"><segment><source id="s">A</source></segment></unit>`),
			`attribute "id" is not supported on <source>`},
		{"empty source", inFile(src("a", "")), `unit "a": <source> is empty`},
		{"blank source", inFile(src("a", " \n ")), `<source> is empty`},
		{"comment in source", inFile(src("a", "A<!-- x -->")), "holds a comment"},
		{"element in source", inFile(src("a", `<pc id="1">A</pc>`)), "element <pc> is not supported in text"},
		{"invisible character", inFile(src("a", "A\u202eB")), "invisible character U+202E"},
		{"zero-width character", inFile(src("a", "A\u200bB")), "invisible character U+200B"},
		{"control character", inFile(src("a", "A&#x7f;")), "invisible character U+007F"},
		{"text too long", inFile(src("a", strings.Repeat("x", maxTextLen+1))), "longer than 4096 bytes"},
		{"placeholder without id", inFile(src("a", `<ph/>`)), `placeholder id "" is not valid`},
		{"placeholder id", inFile(src("a", `<ph id="1"/>`)), `placeholder id "1" is not valid`},
		{"placeholder attribute", inFile(src("a", `<ph id="n" equiv="x"/>`)),
			`attribute "equiv" is not supported on <ph>`},
		{"placeholder with text", inFile(src("a", `<ph id="n">x</ph>`)), `<ph id="n"> has content`},
		{"placeholder with element", inFile(src("a", `<ph id="n"><ph id="m"/></ph>`)), `<ph id="n"> has content`},
		{"placeholder twice", inFile(src("a", `<ph id="n"/> <ph id="n"/>`)), `placeholder "n" is used twice`},
		{"too many placeholders", inFile(src("a", manyPlaceholders(maxPlaceholders+1))), "more than 16 placeholders"},
	})
}

func TestLoadRefusesInvalidKeys(t *testing.T) {
	for _, id := range []string{"", "A", "nav.Help", ".a", "a.", "a..b", "a.-b", "a b", "a/b", ":one", "a:", "a:One",
		"a:one:two", "a:1", strings.Repeat("a", maxKeyLen+1)} {
		t.Run(id, func(t *testing.T) {
			wantLoadError(t, fstest.MapFS{"en.xlf": file(src(id, "A"))}, "en.xlf", "is not a valid key")
		})
	}
}

// TestLoadRefusesCatalog covers the refusals that compare files with each other.
func TestLoadRefusesCatalog(t *testing.T) {
	en := file(src("a", `A <ph id="n"/>`) + src("x:one", "one") + src("x:other", "many"))
	de := func(units string) *fstest.MapFile { return file("de", units) }
	tests := []struct {
		name    string
		files   fstest.MapFS
		file    string
		wantErr string
	}{
		{"no source file", fstest.MapFS{"de.xlf": de(tr("a", "A", "B"))}, "", "no English source file"},
		{"two source files", fstest.MapFS{"a.xlf": en, "b.xlf": en}, "b.xlf", "a.xlf and b.xlf both have no trgLang"},
		{"too many files", fstest.MapFS{"a.xlf": en, "b.xlf": en, "c.xlf": en}, "", "3 files"},
		{"other file", fstest.MapFS{"en.xlf": en, "README": raw("x")}, "README", "not an XLIFF file"},
		{"folder", fstest.MapFS{"en.xlf": en, "x/de.xlf": raw("x")}, "x", "not an XLIFF file"},
		{"too large", fstest.MapFS{"en.xlf": raw(strings.Repeat(" ", maxFileSize+1))}, "en.xlf", "larger than"},
		{"unknown plural form", fstest.MapFS{"en.xlf": file(src("x:few", "a"))}, "en.xlf", `unit "x:few"`},
		{"one plural form", fstest.MapFS{"en.xlf": file(src("x:one", "a"))}, "en.xlf", `unit "x:other": is missing`},
		{"plain and plural", fstest.MapFS{"en.xlf": file(src("x", "a") + src("x:one", "a") + src("x:other", "b"))},
			"en.xlf", "a plain text and a plural at once"},
		{"plural and plain", fstest.MapFS{"en.xlf": file(src("x:one", "a") + src("x", "a"))},
			"en.xlf", "a plain text and a plural at once"},
		{"unit not in source", fstest.MapFS{"en.xlf": en, "de.xlf": de(tr("b", "B", "C"))}, "de.xlf",
			`unit "b": is not in the English source file`},
		{"stale source", fstest.MapFS{"en.xlf": en, "de.xlf": de(tr("a", `B <ph id="n"/>`, `C <ph id="n"/>`))},
			"de.xlf", `unit "a": the source text differs`},
		{"stale placeholder", fstest.MapFS{"en.xlf": en, "de.xlf": de(tr("a", `A <ph id="m"/>`, `C <ph id="m"/>`))},
			"de.xlf", `the source text differs`},
		{"placeholder missing in target", fstest.MapFS{"en.xlf": en, "de.xlf": de(tr("a", `A <ph id="n"/>`, `C`))},
			"de.xlf", `unit "a": the target has the placeholders [], but the source has [n]`},
		{"placeholder renamed in target", fstest.MapFS{"en.xlf": en,
			"de.xlf": de(tr("a", `A <ph id="n"/>`, `C <ph id="m"/>`))}, "de.xlf", `placeholders [m], but the source has [n]`},
		{"extra placeholder in target", fstest.MapFS{"en.xlf": en,
			"de.xlf": de(tr("a", `A <ph id="n"/>`, `<ph id="m"/> <ph id="n"/>`))}, "de.xlf", `placeholders [m n]`},
		{"one plural form translated", fstest.MapFS{"en.xlf": en,
			"de.xlf": de(tr("x:one", "one", "eins") + src("x:other", "many"))}, "de.xlf", `unit "x": only one plural form`},
		{"target language", fstest.MapFS{"en.xlf": en, "de.xlf": de(
			`<unit id="a"><segment><source>A <ph id="n"/></source><target xml:lang="en">B</target></segment></unit>`)},
			"de.xlf", `<target> has xml:lang "en", but the file says "de"`},
		{"empty target", fstest.MapFS{"en.xlf": en, "de.xlf": de(tr("a", `A <ph id="n"/>`, ``))}, "de.xlf",
			`unit "a": <target> is empty`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wantLoadError(t, tt.files, tt.file, tt.wantErr)
		})
	}
}

// TestBuildRefusesTwoFilesOfOneLanguage calls build directly, because Load stops at the number of files first.
func TestBuildRefusesTwoFilesOfOneLanguage(t *testing.T) {
	var docs []document
	for _, f := range []struct {
		name string
		data []byte
	}{
		{"en.xlf", file(src("a", "A")).Data},
		{"de.xlf", file("de", src("a", "A")).Data},
		{"de2.xlf", file("de", src("a", "A")).Data},
	} {
		d, err := parseDocument(f.name, f.data)
		if err != nil {
			t.Fatal(err)
		}
		docs = append(docs, d)
	}
	_, err := build(docs, func(error) {})
	if err == nil || !strings.Contains(err.Error(), `de.xlf and de2.xlf both have trgLang "de"`) {
		t.Errorf("build = %v, want the error about two German files", err)
	}
}

func wantLoadError(t *testing.T, files fstest.MapFS, name, wantErr string) {
	t.Helper()
	c, err := Load(files, func(error) {})
	if err == nil {
		t.Fatalf("Load succeeded with keys %q, want an error with %q", c.Keys(), wantErr)
	}
	msg := err.Error()
	if !strings.HasPrefix(msg, "i18n: ") || !strings.Contains(msg, name) || !strings.Contains(msg, wantErr) {
		t.Errorf("Load = %q, want an error that names %q and has %q", msg, name, wantErr)
	}
}

func manyPlaceholders(n int) string {
	var b strings.Builder
	for i := range n {
		b.WriteString(`<ph id="p` + strconv.Itoa(i) + `"/>`)
	}
	return b.String()
}

func manyUnits(n int) string {
	var b strings.Builder
	for i := range n {
		b.WriteString(src("k"+strconv.Itoa(i), "A"))
	}
	return b.String()
}
