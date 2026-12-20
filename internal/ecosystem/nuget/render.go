// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package nuget

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// pageSize is the number of versions on a page of mirror's registration, the size nuget.org uses
// (https://learn.microsoft.com/nuget/api/registration-base-url-resource#registration-pages-and-leaves). mirror
// writes every page inline, so a client needs one request.
const pageSize = 64

// Render writes the service index, the version list, or the package metadata. The version list and the package
// metadata name the versions of md that are not hidden, in ascending order, and every URL in them points to base.
// The answer is built in memory first, so an error never leaves half a document with the client.
func (a *Adapter) Render(w io.Writer, req ecosystem.Request, md ecosystem.Metadata, hidden map[string]bool,
	base string) error {
	t, err := a.reparse(req)
	if err != nil {
		return err
	}
	if !validBase(base) {
		return errors.New("nuget: base is not an absolute http or https URL without query or fragment")
	}
	base = strings.TrimSuffix(base, "/")
	var buf bytes.Buffer
	switch t.ep {
	case epService:
		renderService(&buf, base)
	case epVersions, epRegistration:
		shown, err := a.shownLeaves(md, t.id, hidden)
		if err != nil {
			return err
		}
		if t.ep == epVersions {
			renderVersions(&buf, shown)
		} else if err := renderRegistration(&buf, base, t.id, shown); err != nil {
			return err
		}
	default:
		return errors.New("nuget: a .nupkg is a file, which the core serves from the blob store")
	}
	_, err = w.Write(buf.Bytes())
	return err
}

// validBase accepts the URL of this mirror: absolute http or https, printable ASCII, with a host, and without user
// information, query, or fragment, because the client appends paths to the URLs mirror writes.
func validBase(base string) bool {
	return validURL(base) && !strings.Contains(base, "?")
}

// shownLeaves returns the leaves of md.Raw whose versions md lists and hidden does not name, in ascending order.
// md.Raw must be the inline index that Metadata wrote. It returns ErrHidden when no leaf is left.
func (a *Adapter) shownLeaves(md ecosystem.Metadata, id string, hidden map[string]bool) ([]leaf, error) {
	pages, err := a.parseIndex(md.Raw)
	if err != nil {
		return nil, err
	}
	for _, p := range pages {
		if p.leaves == nil {
			return nil, errors.New("nuget: the metadata holds a page that is not inline")
		}
	}
	ls, err := a.readLeaves(pages, id)
	if err != nil {
		return nil, err
	}
	decided := make(map[string]bool, len(md.Versions))
	for _, v := range md.Versions {
		if v.Package == id {
			decided[v.Version] = true
		}
	}
	var shown []leaf
	for _, l := range ls.list {
		if decided[l.key] && !hidden[l.key] {
			shown = append(shown, l)
		}
	}
	if len(shown) == 0 {
		return nil, ecosystem.ErrHidden
	}
	slices.SortStableFunc(shown, func(x, y leaf) int { return compareKeys(x.key, y.key) })
	return shown, nil
}

// renderVersions writes the version list of the flat container: the keys, which are the lower-case normalized
// versions the documentation asks for (https://learn.microsoft.com/nuget/api/package-base-address-resource#response).
func renderVersions(buf *bytes.Buffer, shown []leaf) {
	keys := make([]string, len(shown))
	for i, l := range shown {
		keys[i] = l.key
	}
	data, _ := json.Marshal(struct {
		Versions []string `json:"versions"`
	}{keys}) // a list of strings always marshals
	buf.Write(data)
}

type regIndex struct {
	ID    string    `json:"@id"`
	Count int       `json:"count"`
	Items []regPage `json:"items"`
}

type regPage struct {
	ID     string    `json:"@id"`
	Count  int       `json:"count"`
	Lower  string    `json:"lower"`
	Upper  string    `json:"upper"`
	Parent string    `json:"parent"`
	Items  []regLeaf `json:"items"`
}

type regLeaf struct {
	ID             string                     `json:"@id"`
	PackageContent string                     `json:"packageContent"`
	Registration   string                     `json:"registration"`
	CatalogEntry   map[string]json.RawMessage `json:"catalogEntry"`
}

// renderRegistration writes the registration index of the package id with pages of pageSize versions, every page
// inline, and count, lower, and upper taken from the versions it holds. A page and a leaf get the URL of the index
// with a fragment, as nuget.org writes a page that is inline; mirror serves no separate page or leaf document.
func renderRegistration(buf *bytes.Buffer, base, id string, shown []leaf) error {
	self := base + "/" + target{ep: epRegistration, id: id}.path()
	doc := regIndex{ID: self, Items: []regPage{}}
	for start := 0; start < len(shown); start += pageSize {
		chunk := shown[start:min(start+pageSize, len(shown))]
		p := regPage{
			ID:     self + "#page/" + chunk[0].key + "/" + chunk[len(chunk)-1].key,
			Count:  len(chunk),
			Lower:  chunk[0].key,
			Upper:  chunk[len(chunk)-1].key,
			Parent: self,
		}
		for _, l := range chunk {
			leafURL := self + "#version/" + l.key
			content := base + "/" + nupkgPath(id, l.key)
			p.Items = append(p.Items, regLeaf{
				ID:             leafURL,
				PackageContent: content,
				Registration:   self,
				CatalogEntry:   catalogEntry(l, leafURL, content),
			})
		}
		doc.Items = append(doc.Items, p)
	}
	doc.Count = len(doc.Items)
	data, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	buf.Write(data)
	return nil
}
