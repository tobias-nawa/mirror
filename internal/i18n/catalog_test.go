// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package i18n

import (
	"errors"
	"io/fs"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

// recorder collects the errors that a catalog reports.
type recorder struct{ errs []error }

func (r *recorder) report(err error) { r.errs = append(r.errs, err) }

func loadTestdata(t *testing.T) (*Catalog, *recorder) {
	t.Helper()
	rec := &recorder{}
	c, err := Load(os.DirFS("testdata"), rec.report)
	if err != nil {
		t.Fatalf("Load(testdata) = %v", err)
	}
	return c, rec
}

func TestLookup(t *testing.T) {
	c, _ := loadTestdata(t)
	blocked := map[string]string{"age": "2", "cooldown": "3"}
	tests := []struct {
		name string
		lang Tag
		key  string
		args map[string]string
		want string
	}{
		{"English", English, "nav.packages", nil, "Packages"},
		{"German", German, "nav.packages", nil, "Pakete"},
		{"character reference", German, "nav.about", nil, "\u00dcber"},
		{"untranslated falls back to English", German, "nav.help", nil, "Help"},
		{"placeholders English", English, "package.blocked", blocked, "blocked: too new, 2 of 3 days"},
		{"placeholders German", German, "package.blocked", blocked, "gesperrt: zu neu, 2 von 3 Tagen"},
		{"no HTML escaping", English, "package.blocked", map[string]string{"age": "<b>", "cooldown": "&"},
			"blocked: too new, <b> of & days"},
		{"extra arguments are ignored", English, "nav.packages", blocked, "Packages"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := &recorder{}
			c.report = rec.report
			if got := c.T(tt.lang, tt.key, tt.args); got != tt.want {
				t.Errorf("T(%v, %q) = %q, want %q", tt.lang, tt.key, got, tt.want)
			}
			if len(rec.errs) != 0 {
				t.Errorf("reported %v, want nothing", rec.errs)
			}
		})
	}
}

func TestPlural(t *testing.T) {
	c, rec := loadTestdata(t)
	dir := map[string]string{"dir": "cache"}
	tests := []struct {
		lang Tag
		n    int
		want string
	}{
		{English, 0, "0 files in cache"},
		{English, 1, "1 file in cache"},
		{English, -1, "-1 file in cache"},
		{English, 2, "2 files in cache"},
		{English, 11, "11 files in cache"},
		{German, 0, "0 Dateien in cache"},
		{German, 1, "1 Datei in cache"},
		{German, 1000, "1000 Dateien in cache"},
	}
	for _, tt := range tests {
		if got := c.Plural(tt.lang, "files", tt.n, dir); got != tt.want {
			t.Errorf("Plural(%v, files, %d) = %q, want %q", tt.lang, tt.n, got, tt.want)
		}
	}
	if len(rec.errs) != 0 {
		t.Errorf("reported %v, want nothing", rec.errs)
	}
	if dir["count"] != "" {
		t.Error("Plural changed the args map of the caller")
	}
}

func TestLookupErrors(t *testing.T) {
	c, _ := loadTestdata(t)
	tests := []struct {
		name    string
		call    func() string
		want    string
		wantErr string
	}{
		{"unknown key", func() string { return c.T(English, "nav.nothing", nil) }, "[nav.nothing]",
			`key "nav.nothing" is not in the English source file`},
		{"plural key in T", func() string { return c.T(German, "files", nil) }, "[files]", "call Plural"},
		{"plural form as a key", func() string { return c.T(English, "files:one", nil) }, "[files:one]",
			"not in the English source file"},
		{"plain key in Plural", func() string { return c.Plural(English, "nav.help", 2, nil) }, "[nav.help]",
			"call T"},
		{"unknown key in Plural", func() string { return c.Plural(English, "nothing", 2, nil) }, "[nothing]",
			"not in the English source file"},
		{"missing argument", func() string { return c.T(English, "package.blocked", map[string]string{"age": "2"}) },
			"blocked: too new, 2 of [cooldown] days", `argument "cooldown" is missing`},
		{"missing argument in Plural", func() string { return c.Plural(German, "files", 3, nil) },
			"3 Dateien in [dir]", `argument "dir" is missing`},
		{"count in args", func() string {
			return c.Plural(English, "files", 1, map[string]string{"count": "9", "dir": "x"})
		}, "1 file in x", `sets the argument "count" itself`},
		{"unknown language", func() string { return c.T(Tag(9), "nav.packages", nil) }, "Packages",
			"language 9 is not known"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := &recorder{}
			c.report = rec.report
			if got := tt.call(); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
			if len(rec.errs) != 1 || !strings.Contains(rec.errs[0].Error(), tt.wantErr) {
				t.Errorf("reported %v, want one error with %q", rec.errs, tt.wantErr)
			}
		})
	}
}

func TestKeysAndMissing(t *testing.T) {
	c, _ := loadTestdata(t)
	wantKeys := []string{"files", "nav.about", "nav.help", "nav.packages", "package.blocked"}
	if got := c.Keys(); !slices.Equal(got, wantKeys) {
		t.Errorf("Keys() = %q, want %q", got, wantKeys)
	}
	if got := c.Missing(German); !slices.Equal(got, []string{"nav.help"}) {
		t.Errorf("Missing(German) = %q, want [nav.help]", got)
	}
	if got := c.Missing(English); got != nil {
		t.Errorf("Missing(English) = %q, want nil", got)
	}
	if got := c.Missing(Tag(9)); got != nil {
		t.Errorf("Missing(9) = %q, want nil", got)
	}
}

func TestMissingPlural(t *testing.T) {
	c := mustLoad(t, fstest.MapFS{
		"en.xlf": file(src("x:one", "one") + src("x:other", "many")),
		"de.xlf": file(`de`, src("x:one", "one")+src("x:other", "many")),
	})
	if got := c.Missing(German); !slices.Equal(got, []string{"x"}) {
		t.Errorf("Missing(German) = %q, want [x]", got)
	}
}

func TestLoadWithoutTargetFile(t *testing.T) {
	c := mustLoad(t, fstest.MapFS{"en.xlf": file(src("a", "A"))})
	if got := c.T(German, "a", nil); got != "A" {
		t.Errorf("T(German, a) = %q, want the English text", got)
	}
}

func TestLoadAcceptsTargetFileWithoutTargets(t *testing.T) {
	c := mustLoad(t, fstest.MapFS{"en.xlf": file(src("a", "A")), "de.xlf": file(`de`, src("a", "A"))})
	if got := c.Missing(German); !slices.Equal(got, []string{"a"}) {
		t.Errorf("Missing(German) = %q, want [a]", got)
	}
}

func TestLoadNeedsReport(t *testing.T) {
	if _, err := Load(fstest.MapFS{"en.xlf": file(src("a", "A"))}, nil); err == nil {
		t.Fatal("Load without a report function succeeded")
	}
}

// failFS lists its files, but opening one of them fails.
type failFS struct{ fstest.MapFS }

func (f failFS) Open(name string) (fs.File, error) {
	if name == "." {
		return f.MapFS.Open(name)
	}
	return nil, &fs.PathError{Op: "open", Path: name, Err: errors.New("disk error")}
}

// readFailFS opens its files, but reading them fails.
type readFailFS struct{ fstest.MapFS }

func (f readFailFS) Open(name string) (fs.File, error) {
	file, err := f.MapFS.Open(name)
	if name == "." || err != nil {
		return file, err
	}
	return readFailFile{file}, nil
}

type readFailFile struct{ fs.File }

func (readFailFile) Read([]byte) (int, error) { return 0, errors.New("read error") }

// brokenFS fails on every call.
type brokenFS struct{}

func (brokenFS) Open(name string) (fs.File, error) {
	return nil, &fs.PathError{Op: "open", Path: name, Err: errors.New("disk error")}
}

func TestLoadFileSystemErrors(t *testing.T) {
	files := fstest.MapFS{"en.xlf": file(src("a", "A"))}
	if _, err := Load(failFS{MapFS: files}, func(error) {}); err == nil || !strings.Contains(err.Error(), "disk error") {
		t.Errorf("Load with a failing Open = %v, want the disk error", err)
	}
	if _, err := Load(readFailFS{MapFS: files}, func(error) {}); err == nil ||
		!strings.Contains(err.Error(), "en.xlf: read error") {
		t.Errorf("Load with a failing Read = %v, want the read error", err)
	}
	if _, err := Load(brokenFS{}, func(error) {}); err == nil ||
		!strings.Contains(err.Error(), "cannot list") {
		t.Errorf("Load with a failing ReadDir = %v, want the listing error", err)
	}
}

func mustLoad(t *testing.T, fsys fs.FS) *Catalog {
	t.Helper()
	c, err := Load(fsys, func(err error) { t.Errorf("reported %v", err) })
	if err != nil {
		t.Fatalf("Load = %v", err)
	}
	return c
}

const xliffHead = `<?xml version="1.0" encoding="UTF-8"?>` + "\n" +
	`<xliff xmlns="urn:oasis:names:tc:xliff:document:2.0" version="2.0" srcLang="en"`

// file builds an XLIFF file from units. With a leading language argument it is a target file of that language.
func file(parts ...string) *fstest.MapFile {
	trg := ""
	if len(parts) > 1 {
		trg = ` trgLang="` + parts[0] + `"`
		parts = parts[1:]
	}
	return raw(xliffHead + trg + `><file id="ui">` + parts[0] + `</file></xliff>`)
}

func raw(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }

// src builds a unit with a source text.
func src(id, source string) string {
	return `<unit id="` + id + `"><segment><source>` + source + `</source></segment></unit>`
}

// tr builds a unit with a source and a target text.
func tr(id, source, target string) string {
	return `<unit id="` + id + `"><segment><source>` + source + `</source><target>` + target +
		`</target></segment></unit>`
}

func TestLoadJoinsTextPieces(t *testing.T) {
	// The decoder returns a CDATA section and a character reference as separate pieces of text. They are joined, so
	// that the source of the German file equals the English source written another way.
	c := mustLoad(t, fstest.MapFS{
		"en.xlf": file(src("a", `A<![CDATA[<B>]]>&#x43; <ph id="n"/>`)),
		"de.xlf": file("de", tr("a", `A&lt;B&gt;C <ph id="n"/>`, `D <ph id="n"/>`)),
	})
	if got := c.T(English, "a", map[string]string{"n": "1"}); got != "A<B>C 1" {
		t.Errorf("T(English, a) = %q, want %q", got, "A<B>C 1")
	}
}
