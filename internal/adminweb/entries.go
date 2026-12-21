// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminweb

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/tobias-nawa/mirror/internal/service/admin"
	"github.com/tobias-nawa/mirror/internal/service/user"
	"github.com/tobias-nawa/mirror/internal/web"
)

// The deny and allow entries of one mirror on mirror-detail (docs/screens/mirror-detail.md). A deny entry needs
// packages.block, an allow entry policy.write; the core checks both. An entry of the config file is read only.

const (
	// mirrorsPath is the start of the path of a mirror.
	mirrorsPath = "/mirrors/"
	// sourceFile is the source of an entry of the config file (DenyEntry.source of api/openapi.yaml).
	sourceFile = "file"
)

// entryLists are the two lists by the segment of their path.
var entryLists = map[string]admin.EntryList{"deny": admin.DenyList, "allow": admin.AllowList}

// entrySection is one list of entries of a mirror.
type entrySection struct {
	Mirror  string
	List    string
	Entries []admin.EntryView
}

// mirrorEntries is the content of the entries part of mirror-detail.
type mirrorEntries struct {
	Mirror      string
	Deny, Allow entrySection
}

// entryForm is the content of the form of a new entry.
type entryForm struct {
	Mirror, List string
	In           admin.EntryRequest
	Refused      []web.Message
}

// entryRemoval is the content of the confirmation before an entry is removed.
type entryRemoval struct {
	Mirror, List string
	Entry        admin.EntryView
}

func (p pages) entries(mux *http.ServeMux) {
	p.handle(mux, "GET "+mirrorsPath+"{name}", p.mirrorEntries)
	p.handle(mux, "GET "+mirrorsPath+"{name}/{list}/new", p.entryForm)
	p.handle(mux, "POST "+mirrorsPath+"{name}/{list}", p.addEntry)
	p.handle(mux, "GET "+mirrorsPath+"{name}/{list}/{id}/remove", p.confirmEntry)
	p.handle(mux, "POST "+mirrorsPath+"{name}/{list}/{id}/remove", p.removeEntry)
}

// mirrorOf returns the mirror and the list that the path of r names. A mirror that the settings do not hold, or a
// list other than deny and allow, gets the notice of a missing page.
func (p pages) mirrorOf(w http.ResponseWriter, r *http.Request, withList bool) (string, string, bool) {
	name, list := r.PathValue("name"), r.PathValue("list")
	if p.acc.MirrorType(name) == "" {
		p.site.Notice(w, r, http.StatusNotFound, web.Message{Key: "mirror-detail.no-such-mirror"}, "/")
		return "", "", false
	}
	if _, ok := entryLists[list]; withList && !ok {
		p.site.Notice(w, r, http.StatusNotFound, web.Message{Key: "mirror-detail.no-such-entry"},
			mirrorsPath+url.PathEscape(name))
		return "", "", false
	}
	return name, list, true
}

func (p pages) mirrorEntries(w http.ResponseWriter, r *http.Request) {
	name, _, ok := p.mirrorOf(w, r, false)
	if !ok {
		return
	}
	who, err := p.caller(r)
	if err != nil {
		p.refused(w, r, "common.cannot-read", "/", err)
		return
	}
	out := mirrorEntries{Mirror: name, Deny: entrySection{Mirror: name, List: "deny"},
		Allow: entrySection{Mirror: name, List: "allow"}}
	// The entries of the package type come first; they change on security-defaults, so they have no Remove here.
	typ := p.acc.MirrorType(name)
	for _, s := range []*entrySection{&out.Deny, &out.Allow} {
		for _, level := range [][]string{{"type", typ}, {"mirror", name}} {
			page, err := p.ops.ListEntries(r.Context(), who, entryLists[s.List],
				mustQuery(admin.EntryListParams, level[0], level[1], "limit", "500"))
			if err != nil {
				p.refused(w, r, "common.cannot-read", "/", err)
				return
			}
			s.Entries = append(s.Entries, page.Items...)
		}
	}
	p.site.Render(w, r, "mirror-entries", 0, out)
}

func (p pages) entryForm(w http.ResponseWriter, r *http.Request) {
	name, list, ok := p.mirrorOf(w, r, true)
	if !ok {
		return
	}
	p.site.Render(w, r, "mirror-entry-new", 0, entryForm{Mirror: name, List: list})
}

func (p pages) addEntry(w http.ResponseWriter, r *http.Request) {
	name, list, ok := p.mirrorOf(w, r, true)
	if !ok || !readForm(w, r) {
		return
	}
	f := r.PostForm
	in := admin.EntryRequest{Mirror: name, Package: strings.TrimSpace(f.Get("package")),
		Version: strings.TrimSpace(f.Get("version")), Reason: strings.TrimSpace(f.Get("reason"))}
	who, err := p.caller(r)
	if err == nil {
		_, err = p.ops.CreateEntry(r.Context(), who, entryLists[list], func(req *admin.EntryRequest) error {
			*req = in
			return nil
		})
	}
	if err == nil {
		web.SeeOther(w, mirrorsPath+url.PathEscape(name))
		return
	}
	status, detail := user.Refusal(err)
	p.site.Render(w, r, "mirror-entry-new", status, entryForm{Mirror: name, List: list, In: in,
		Refused: []web.Message{{Key: "mirror-detail.not-added", Args: []string{"reason", detail}}}})
}

// entryOf reads the entry of the path of r, and answers 404 when it is not an entry of the database on this mirror:
// an entry of the package type changes on security-defaults, an entry of the config file in the file.
func (p pages) entryOf(w http.ResponseWriter, r *http.Request) (entryRemoval, user.Caller, bool) {
	name, list, ok := p.mirrorOf(w, r, true)
	if !ok {
		return entryRemoval{}, user.Caller{}, false
	}
	back := mirrorsPath + url.PathEscape(name)
	who, err := p.caller(r)
	var e admin.EntryView
	if err == nil {
		e, err = p.ops.GetEntry(r.Context(), who, entryLists[list], r.PathValue("id"))
	}
	switch {
	case err != nil && admin.AsProblem(err).Code != admin.ProblemNotFound:
		p.refused(w, r, "common.cannot-read", back, err)
		return entryRemoval{}, who, false
	case err != nil || e.Mirror != name || e.Source == sourceFile:
		p.site.Notice(w, r, http.StatusNotFound, web.Message{Key: "mirror-detail.no-such-entry"}, back)
		return entryRemoval{}, who, false
	}
	return entryRemoval{Mirror: name, List: list, Entry: e}, who, true
}

func (p pages) confirmEntry(w http.ResponseWriter, r *http.Request) {
	if e, _, ok := p.entryOf(w, r); ok {
		p.site.Render(w, r, "mirror-entry-remove", 0, e)
	}
}

func (p pages) removeEntry(w http.ResponseWriter, r *http.Request) {
	if !readForm(w, r) {
		return
	}
	e, who, ok := p.entryOf(w, r)
	if !ok {
		return
	}
	back := mirrorsPath + url.PathEscape(e.Mirror)
	if err := p.ops.DeleteEntry(r.Context(), who, entryLists[e.List], e.Entry.ID, etag(r.PostForm)); err != nil {
		p.refused(w, r, "mirror-detail.not-removed", back, err)
		return
	}
	web.SeeOther(w, back)
}
