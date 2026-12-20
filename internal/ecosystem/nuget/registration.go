// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package nuget

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"
)

// Limits on the registration of one package. The API sets none.
const (
	// maxDocBytes bounds one registration index or page. nuget.org sent 367330 bytes for the index of
	// Newtonsoft.Json, 86 versions inline, on 2026-12-18; it inlines up to 127 versions
	// (https://learn.microsoft.com/nuget/api/registration-base-url-resource#registration-pages-and-leaves).
	// 32 MiB is 60 times the size per version of that index. Starting value.
	maxDocBytes = 32 << 20
	// maxTotalBytes bounds all pages of one package together. Starting value.
	maxTotalBytes = 128 << 20
	// maxPages bounds the pages of one index. nuget.org puts 64 versions on a page. Starting value.
	maxPages = 2048
	// maxLeaves bounds the versions of one package. Starting value.
	maxLeaves = 100000
)

var (
	errNotObject = errors.New("a registration document is not a JSON object")
	errItems     = errors.New("a registration document has no list of items")
	errTooMany   = errors.New("the registration lists more pages or versions than the limit")
	errPageURL   = errors.New("a registration page that is not inline has no usable URL")
	errBounds    = errors.New("a registration page holds a version outside its lower and upper bounds")
)

// page is one registration page.
type page struct {
	url          string            // @id; checked when the page is not inline
	lower, upper string            // the keys of the bounds; empty when a bound is not a version
	leaves       []json.RawMessage // nil when the page is not inline
}

// parseIndex reads a registration index: an object whose "items" lists page objects
// (https://learn.microsoft.com/nuget/api/registration-base-url-resource#registration-index).
func (a *Adapter) parseIndex(raw []byte) ([]page, error) {
	m, ok := object(raw)
	if !ok {
		return nil, errNotObject
	}
	items, ok := array(m["items"])
	if !ok {
		return nil, errItems
	}
	if len(items) > maxPages {
		return nil, errTooMany
	}
	pages := make([]page, 0, len(items))
	for _, item := range items {
		p, err := a.readPage(item, false)
		if err != nil {
			return nil, err
		}
		pages = append(pages, p)
	}
	return pages, nil
}

// readPage reads a page object of an index, or a page document when needItems is set: a page document must list
// its leaves (https://learn.microsoft.com/nuget/api/registration-base-url-resource#registration-page).
func (a *Adapter) readPage(raw json.RawMessage, needItems bool) (page, error) {
	m, ok := object(raw)
	if !ok {
		return page{}, errNotObject
	}
	var p page
	p.url, _ = str(m["@id"])
	if s, ok := str(m["lower"]); ok {
		p.lower, _ = a.key(s)
	}
	if s, ok := str(m["upper"]); ok {
		p.upper, _ = a.key(s)
	}
	if _, present := m["items"]; !present {
		if needItems || !validURL(p.url) {
			return page{}, errPageURL
		}
		return p, nil
	}
	items, ok := array(m["items"])
	if !ok {
		return page{}, errItems
	}
	if len(items) > maxLeaves {
		return page{}, errTooMany
	}
	p.leaves = items
	return p, nil
}

// leaf is what mirror reads from one registration leaf.
type leaf struct {
	key       string                     // the key of catalogEntry.version
	version   string                     // catalogEntry.version as the upstream writes it
	published time.Time                  // zero when the leaf states no usable time
	content   string                     // the URL of the .nupkg
	catalog   string                     // the URL of the catalog leaf; empty when unusable
	entry     map[string]json.RawMessage // catalogEntry
}

// readLeaf reads a leaf object of a page
// (https://learn.microsoft.com/nuget/api/registration-base-url-resource#registration-leaf-object-in-a-page). A
// leaf is usable when its catalogEntry is an object whose "id" names the package id and whose "version" has a
// key, and when it has a packageContent URL. Every other leaf is left out, so its version is never listed. A leaf
// of the package that is not usable returns its key, if it has one, and false.
func (a *Adapter) readLeaf(raw json.RawMessage, id string) (leaf, bool) {
	m, ok := object(raw)
	if !ok {
		return leaf{}, false
	}
	entry, ok := object(m["catalogEntry"])
	if !ok {
		return leaf{}, false
	}
	pkg, ok := str(entry["id"])
	if !ok || !a.sameID(pkg, id) {
		return leaf{}, false
	}
	l := leaf{entry: entry, published: publishTime(entry)}
	if l.version, ok = str(entry["version"]); !ok {
		return leaf{}, false
	}
	if l.key, ok = a.key(l.version); !ok {
		return leaf{}, false
	}
	l.content, _ = str(m["packageContent"])
	if !validURL(l.content) {
		return leaf{key: l.key}, false
	}
	if c, ok := str(entry["@id"]); ok && validURL(c) {
		l.catalog = c
	}
	return l, true
}

// leaves is the usable leaves of a registration, in the order of the pages.
type leaves struct {
	list     []leaf
	rejected map[string]bool // keys of versions that the upstream lists in a form mirror cannot use
	listed   int             // every leaf of the pages
}

// readLeaves reads the leaves of the inline pages. Two leaves with one key, such as 1.0.0 and 1.0.0+build, are
// both left out: a server must not hold both
// (https://learn.microsoft.com/nuget/concepts/package-versioning#normalized-version-numbers), and mirror cannot
// tell which one the client would get. A leaf outside the bounds of its page makes the registration unusable:
// a request for one version reads only the pages whose bounds hold it, so such a leaf could hide a second leaf
// of that version.
func (a *Adapter) readLeaves(pages []page, id string) (leaves, error) {
	out := leaves{rejected: make(map[string]bool)}
	index := make(map[string]int)
	for _, p := range pages {
		out.listed += len(p.leaves)
		if out.listed > maxLeaves {
			return leaves{}, errTooMany
		}
		for _, raw := range p.leaves {
			l, ok := a.readLeaf(raw, id)
			if l.key != "" && !mayHold(p, l.key) {
				return leaves{}, errBounds
			}
			switch {
			case !ok && l.key != "":
				out.rejected[l.key] = true
			case !ok, out.rejected[l.key]:
			case index[l.key] > 0:
				out.rejected[l.key] = true
			default:
				out.list = append(out.list, l)
				index[l.key] = len(out.list)
			}
		}
	}
	kept := out.list[:0]
	for _, l := range out.list {
		if !out.rejected[l.key] {
			kept = append(kept, l)
		}
	}
	out.list = kept
	return out, nil
}

// inlineIndex writes the pages, which Metadata has all read, as one registration index with every page inline. Each
// leaf stays byte for byte as the upstream sent it.
func inlineIndex(pages []page) []byte {
	var b bytes.Buffer
	b.WriteString(`{"items":[`)
	n := 0
	for _, p := range pages {
		if n > 0 {
			b.WriteByte(',')
		}
		n++
		b.WriteString(`{"@id":`)
		b.Write(quote(p.url))
		b.WriteString(`,"items":[`)
		b.Write(bytes.Join(rawBytes(p.leaves), []byte(",")))
		b.WriteString("]}")
	}
	b.WriteString("]}")
	return b.Bytes()
}

func rawBytes(list []json.RawMessage) [][]byte {
	out := make([][]byte, len(list))
	for i, r := range list {
		out[i] = r
	}
	return out
}
