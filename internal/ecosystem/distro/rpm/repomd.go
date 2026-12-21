// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package rpm

import (
	"bytes"
	"encoding/xml"
	"errors"
	"strings"
)

// maxDataEntries bounds the data elements of one repomd.xml. Fedora 44 updates lists 13 (read on 2026-12-21).
// Starting value.
const maxDataEntries = 256

var (
	errRepomd     = errors.New("repomd.xml is not a repository index")
	errNoPrimary  = errors.New("repomd.xml names no usable package list")
	errDataTwice  = errors.New("repomd.xml names one file or one type twice")
	errDataLimits = errors.New("repomd.xml has more data elements than mirror reads")
)

// checksum is a checksum element: the algorithm in the attribute type and the hex value as text.
type checksum struct {
	Type  string `xml:"type,attr"`
	Value string `xml:",chardata"`
}

// hash returns the algorithm and the lower-case value when the algorithm is one the core checks and the value is a
// hex digest of its length, and false otherwise.
func (c checksum) hash() (string, string, bool) {
	v := strings.ToLower(strings.TrimSpace(c.Value))
	want := map[string]int{HashSHA256: 64, HashSHA512: 128}[c.Type]
	if want == 0 || len(v) != want || strings.Trim(v, "0123456789abcdef") != "" {
		return "", "", false
	}
	return c.Type, v, true
}

// location is a location element. A location with xml:base names a file on another host, which mirror never
// fetches; Base keeps every attribute so that one in any namespace is seen.
type location struct {
	Href  string     `xml:"href,attr"`
	Attrs []xml.Attr `xml:",any,attr"`
}

// based reports whether the location has an xml:base attribute.
func (l location) based() bool {
	for _, a := range l.Attrs {
		if a.Name.Local == "base" {
			return true
		}
	}
	return false
}

// dataEntry is one data element of repomd.xml.
type dataEntry struct {
	Type         string   `xml:"type,attr"`
	Checksum     checksum `xml:"checksum"`
	OpenChecksum checksum `xml:"open-checksum"`
	Location     location `xml:"location"`
}

// repomd is what the adapter reads from repomd.xml: the data files by their name in repodata/.
type repomd struct {
	byName  map[string]dataEntry
	primary string // the name of the package list, "" when there is none
}

// parseRepomd reads repomd.xml. A data element whose location is not a file directly in repodata/, or that has
// xml:base, is left out: mirror serves no file that it would have to fetch from elsewhere.
func parseRepomd(raw []byte) (repomd, error) {
	var doc struct {
		XMLName xml.Name    `xml:"repomd"`
		Data    []dataEntry `xml:"data"`
	}
	d := xml.NewDecoder(bytes.NewReader(raw))
	if err := d.Decode(&doc); err != nil {
		return repomd{}, errRepomd
	}
	if len(doc.Data) > maxDataEntries {
		return repomd{}, errDataLimits
	}
	md := repomd{byName: make(map[string]dataEntry, len(doc.Data))}
	types := map[string]bool{}
	for _, e := range doc.Data {
		name, ok := strings.CutPrefix(e.Location.Href, repodataDir)
		if !ok || name == "" || strings.ContainsAny(name, "/\\") || name == "." || name == ".." ||
			e.Location.based() {
			continue
		}
		if _, dup := md.byName[name]; dup || types[e.Type] {
			return repomd{}, errDataTwice
		}
		md.byName[name] = e
		types[e.Type] = true
		if e.Type == "primary" {
			md.primary = name
		}
	}
	return md, nil
}
