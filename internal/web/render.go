// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package web holds what the user web UI and the admin web UI share (docs/concepts/06-architecture.md): the layout
// and the login page as html/template files, the static files, the security headers, and the rendering of a page
// in one language. It registers no route and imports no package of mirror: internal/userweb and internal/adminweb
// pass in the text of each language, the answer of the core to a login, and the data of a page.
package web

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"path"
	"slices"
	"strings"
	"time"
)

// Text is the translated text of one language.
type Text interface {
	// Lang is the BCP 47 tag of the language, for the lang attribute and Content-Language.
	Lang() string
	// Name is the name of the language in that language, for the language menu.
	Name() string
	// T returns the text of a key with its placeholders filled from args.
	T(key string, args map[string]string) string
}

// Message is a text key with the values of its placeholders, as pairs of name and value.
type Message struct {
	Key  string
	Args []string
}

// Viewer is the person of a session, as the header of a page shows it. Language is the choice of the user record:
// the tag of a language, or "" for the browser.
type Viewer struct {
	Name, Role, Language string
}

// Language is one entry of the language menu: the tag, and the name of the language in that language.
type Language struct {
	Tag, Name string
}

// Part is a piece of a translated text: a fixed text of the catalog, or the value of a placeholder, which the layout
// wraps in <bdi> so that a value written right to left cannot reorder the text around it.
type Part struct {
	Text  string
	Value bool
}

// NavItem is one entry of the navigation: the key of its text and the path it links to.
type NavItem struct {
	Key, Path string
}

// Page is what Render puts into the layout. The templates read every field.
type Page struct {
	// Name is the template of the content: a file <name>.html.
	Name string
	// Status is the status code; 0 means 200.
	Status int
	// Lang is the tag of the language of the page; Render falls back to the first language for an unknown one.
	Lang string
	// FromHeader is set when the language came from Accept-Language, so that a cache keeps one copy per header.
	FromHeader bool
	// Admin selects the brand of the admin web UI.
	Admin bool
	// Viewer is the person of the session; nil on the login page.
	Viewer *Viewer
	// Nav is the navigation of the role of the viewer; Path marks the entry of the page.
	Nav  []NavItem
	Path string
	// Languages are the entries of the language menu after "browser".
	Languages []Language
	// Data is the content of the page.
	Data any
	// Refresh is a local path that the page sends the browser to at once, without a script.
	Refresh string
}

//go:embed templates/*.html
var ownTemplates embed.FS

// layoutFile is the frame of every page; it executes the template "content" of the page. partsFile holds the
// templates that the pages of both web UIs share, such as the lines of a refused change.
const (
	layoutFile = "layout.html"
	partsFile  = "parts.html"
)

// Renderer holds the parsed templates of one web UI: for each language, one template per page, each with the
// layout. It is safe for concurrent use.
type Renderer struct {
	pages map[string]map[string]*template.Template
	first string
	log   *slog.Logger
}

// NewRenderer parses the layout, the login page, and every *.html file in the folder dir of pages, once per
// language of texts. A page file defines the template "content". The first language of texts is the fallback.
func NewRenderer(pages fs.FS, dir string, texts []Text, log *slog.Logger) (*Renderer, error) {
	if len(texts) == 0 {
		return nil, errors.New("web: no language")
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	r := &Renderer{pages: map[string]map[string]*template.Template{}, first: texts[0].Lang(), log: log}
	for _, tx := range texts {
		set := map[string]*template.Template{}
		if err := parsePages(set, ownTemplates, "templates", tx); err != nil {
			return nil, err
		}
		if pages != nil {
			if err := parsePages(set, pages, dir, tx); err != nil {
				return nil, err
			}
		}
		r.pages[tx.Lang()] = set
	}
	return r, nil
}

// parsePages parses every page file in the folder dir of fsys, each with the layout, into set.
func parsePages(set map[string]*template.Template, fsys fs.FS, dir string, tx Text) error {
	files, err := fs.Glob(fsys, path.Join(dir, "*.html"))
	if err != nil {
		return err
	}
	for _, file := range files {
		if base := path.Base(file); base == layoutFile || base == partsFile {
			continue
		}
		name := strings.TrimSuffix(path.Base(file), ".html")
		if _, ok := set[name]; ok {
			return fmt.Errorf("web: two pages are named %q", name)
		}
		t, err := template.New(layoutFile).Option("missingkey=error").Funcs(funcs(tx)).
			ParseFS(ownTemplates, path.Join("templates", layoutFile), path.Join("templates", partsFile))
		if err != nil {
			return err
		}
		if t, err = t.ParseFS(fsys, file); err != nil {
			return err
		}
		set[name] = t
	}
	return nil
}

// funcs are the template functions of one language. Each text key in a template is a string constant, so a test
// finds every key the UIs use.
func funcs(tx Text) template.FuncMap {
	return template.FuncMap{
		"t":        func(key string, pairs ...string) string { return tx.T(key, argMap(pairs)) },
		"msg":      func(m Message) []Part { return parts(tx, m) },
		"m":        func(key string, pairs ...string) []Part { return parts(tx, Message{Key: key, Args: pairs}) },
		"age":      func(d time.Duration) string { return Age(tx, d) },
		"utc":      func(t time.Time) string { return UTC(tx, t) },
		"datetime": func(t time.Time) string { return t.UTC().Format(time.RFC3339) },
		"date":     func(t time.Time) string { return t.UTC().Format(time.DateOnly) },
		"minute":   func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04") },
		"second":   func(t time.Time) string { return t.UTC().Format(time.DateTime) },
		"join":     func(s []string) string { return strings.Join(s, ", ") },
		"has":      func(s []string, v string) bool { return slices.Contains(s, v) },
		"days":     days,
	}
}

// mark is the byte around the name of a placeholder while parts splits a text. XML 1.0 has no NUL character, so no
// text of a translation file holds one.
const mark = "\x00"

// parts returns the text of m in the language of tx, split into the fixed text and the values of its placeholders.
func parts(tx Text, m Message) []Part {
	args := argMap(m.Args)
	marks := make(map[string]string, len(args))
	for name := range args {
		marks[name] = mark + name + mark
	}
	var out []Part
	for i, piece := range strings.Split(tx.T(m.Key, marks), mark) {
		switch {
		case i%2 == 1:
			out = append(out, Part{Text: args[piece], Value: true})
		case piece != "":
			out = append(out, Part{Text: piece})
		}
	}
	return out
}

// argMap turns pairs of name and value into the arguments of a text. A name without a value gets the empty value.
func argMap(pairs []string) map[string]string {
	if len(pairs) == 0 {
		return nil
	}
	m := make(map[string]string, (len(pairs)+1)/2)
	for i := 0; i < len(pairs); i += 2 {
		v := ""
		if i+1 < len(pairs) {
			v = pairs[i+1]
		}
		m[pairs[i]] = v
	}
	return m
}

// Render writes the page p. The page is built in memory first, so a template error answers 500 and never sends half
// a page. Every answer carries the security headers, Content-Language, and Cache-Control: no-store, because a page
// shows data of the person who is logged in.
func (r *Renderer) Render(w http.ResponseWriter, p Page) {
	set, ok := r.pages[p.Lang]
	if !ok {
		p.Lang, set = r.first, r.pages[r.first]
	}
	t, ok := set[p.Name]
	if !ok {
		r.log.Error("a web page has no template", "page", p.Name)
		Plain(w, http.StatusInternalServerError, "mirror cannot show this page")
		return
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, p); err != nil {
		// The error of a template can quote data of the page, so the log names the page only.
		r.log.Error("a web page failed to render", "page", p.Name)
		Plain(w, http.StatusInternalServerError, "mirror cannot show this page")
		return
	}
	h := w.Header()
	SetHeaders(h)
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Language", p.Lang)
	h.Set("Cache-Control", "no-store")
	if p.FromHeader {
		h.Add("Vary", "Accept-Language")
	}
	status := p.Status
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

// Plain answers status with a fixed text that names nothing of the request, with the security headers.
func Plain(w http.ResponseWriter, status int, text string) {
	h := w.Header()
	SetHeaders(h)
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(text + "\n"))
}
