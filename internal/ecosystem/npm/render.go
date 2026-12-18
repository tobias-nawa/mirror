// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package npm

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"strings"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
)

// fullMembers are the top-level members of the full form that mirror passes on: the fields that
// https://github.com/npm/registry/blob/main/docs/responses/package-metadata.md lists. Every other member is
// dropped, among them _attachments and the stagedVersions and policyRestrictions objects, from which
// npm-pick-manifest 11.0.3 can pick a version that mirror did not decide.
var fullMembers = map[string]bool{
	"_id": true, "_rev": true, "name": true, "description": true, "users": true, "author": true, "bugs": true,
	"contributors": true, "homepage": true, "keywords": true, "license": true, "maintainers": true,
	"readme": true, "readmeFilename": true, "repository": true,
}

// abbreviatedFields are the members of a version object in the abbreviated form (package-metadata.md,
// "Abbreviated version object"). bundledDependencies is the older spelling that npm still reads, and libc is read
// by npm-install-checks 8.0.0 next to os and cpu.
var abbreviatedFields = map[string]bool{
	"name": true, "version": true, "deprecated": true, "dependencies": true, "acceptDependencies": true,
	"optionalDependencies": true, "devDependencies": true, "bundleDependencies": true, "bundledDependencies": true,
	"peerDependencies": true, "peerDependenciesMeta": true, "bin": true, "directories": true, "dist": true,
	"engines": true, "_hasShrinkwrap": true, "funding": true, "cpu": true, "os": true, "libc": true,
}

// shown is a version that the answer may list: decided, not hidden, and with a hash.
type shown struct {
	sv         semver
	path, hash string
}

// Render writes the package document in the form of req. It lists only the versions of md that are not hidden and
// have a hash, points their dist.tarball to base, and sets dist.integrity to the hash that mirror checks. "time"
// keeps "created", "modified", and the listed versions, and "dist-tags" is repaired by moveTags. The answer is
// built in memory first, so an error never leaves half a document with the client.
func (a *Adapter) Render(w io.Writer, req ecosystem.Request, md ecosystem.Metadata, hidden map[string]bool,
	base string) error {
	t, err := reparse(req)
	if err != nil {
		return err
	}
	if t.version != "" {
		return errors.New("npm: a tarball is a file, which the core serves from the blob store")
	}
	if req.Form != FormFull && req.Form != FormAbbreviated {
		return errors.New("npm: the request has no form")
	}
	if u, err := url.Parse(base); err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" {
		return errors.New("npm: base is not an absolute http or https URL")
	}
	show := shownVersions(md, t.name, hidden)
	if len(show) == 0 {
		return ecosystem.ErrHidden
	}
	r := renderer{form: req.Form, base: strings.TrimSuffix(base, "/"), show: show}
	if err := walkDoc(md.Raw, r.member); err != nil {
		return err
	}
	if len(r.listed) == 0 {
		return errors.New("npm: the metadata does not belong to this document")
	}
	r.finish()
	_, err = w.Write(r.out.Bytes())
	return err
}

// shownVersions returns the versions of md that the answer may list.
func shownVersions(md ecosystem.Metadata, name string, hidden map[string]bool) map[string]shown {
	out := make(map[string]shown)
	for _, v := range md.Versions {
		sv, ok := parseVersion(v.Version)
		if !ok || hidden[v.Version] || v.Package != name || len(v.Files) != 1 {
			continue
		}
		path := tarballPath(name, v.Version)
		if v.Files[0].Path != path {
			continue
		}
		for _, h := range v.Files[0].Hashes {
			if h.Algorithm == HashSHA512 && len(h.Value) == 2*sha512Size {
				out[v.Version] = shown{sv: sv, path: path, hash: h.Value}
			}
		}
	}
	return out
}

// renderer writes one document.
type renderer struct {
	form, base string
	show       map[string]shown
	out        bytes.Buffer
	n          int // members written
	listed     map[string]semver
	tags       []member
	times      []member
}

// member is a key and its JSON value.
type member struct {
	key   string
	value json.RawMessage
}

// member handles one top-level member of the upstream document.
func (r *renderer) member(dec *json.Decoder, key string) error {
	switch key {
	case "versions":
		return r.versions(dec)
	case "dist-tags":
		return r.collect(dec, &r.tags)
	case "time":
		return r.collect(dec, &r.times)
	}
	var v json.RawMessage
	if err := dec.Decode(&v); err != nil {
		return err
	}
	if key == "name" || r.form == FormFull && fullMembers[key] {
		r.write(key, v)
	}
	return nil
}

// collect keeps the members of an object whose values are strings.
func (r *renderer) collect(dec *json.Decoder, into *[]member) error {
	return walkObject(dec, func(key string) error {
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return err
		}
		if _, ok := str(v); ok && len(*into) < maxTimes {
			*into = append(*into, member{key, v})
		}
		return nil
	})
}

// versions writes the shown versions of "versions".
func (r *renderer) versions(dec *json.Decoder) error {
	var b bytes.Buffer
	r.listed = make(map[string]semver)
	err := walkObject(dec, func(key string) error {
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return err
		}
		s, ok := r.show[key]
		if !ok {
			return nil
		}
		obj, err := r.version(v, s)
		if err != nil {
			return err
		}
		if len(r.listed) > 0 {
			b.WriteByte(',')
		}
		b.Write(quote(key))
		b.WriteByte(':')
		b.Write(obj)
		r.listed[key] = s.sv
		return nil
	})
	if err != nil {
		return err
	}
	r.write("versions", json.RawMessage("{"+b.String()+"}"))
	return nil
}

// version rewrites one version object: dist.tarball points to mirror and dist.integrity is the checked hash. The
// abbreviated form keeps its fields only and states hasInstallScript when the version has lifecycle scripts, as
// the registry does; the wider flag of the policy is not written there.
func (r *renderer) version(raw json.RawMessage, s shown) ([]byte, error) {
	m, ok := object(raw)
	dist, distOK := object(m["dist"])
	if !ok || !distOK {
		return nil, errors.New("npm: a version object of the metadata is not usable")
	}
	sum, err := hex.DecodeString(s.hash)
	if err != nil {
		return nil, errors.New("npm: the metadata holds a hash that is not hex")
	}
	dist["tarball"] = quote(r.base + "/" + s.path)
	dist["integrity"] = quote("sha512-" + base64.StdEncoding.EncodeToString(sum))
	if m["dist"], err = json.Marshal(dist); err != nil {
		return nil, err
	}
	if r.form == FormAbbreviated {
		scripts := lifecycleScripts(m)
		for k := range m {
			if !abbreviatedFields[k] {
				delete(m, k)
			}
		}
		if scripts {
			m["hasInstallScript"] = json.RawMessage("true")
		}
	}
	return json.Marshal(m)
}

// finish writes the members that depend on the listed versions, and closes the document.
func (r *renderer) finish() {
	r.write("dist-tags", object2json(moveTags(r.tags, r.listed)))
	modified := json.RawMessage(nil)
	var times []member
	for _, t := range r.times {
		if _, ok := r.listed[t.key]; ok || t.key == "created" || t.key == "modified" {
			times = append(times, t)
		}
		if t.key == "modified" {
			modified = t.value
		}
	}
	switch {
	case r.form == FormFull:
		r.write("time", object2json(times))
	case modified != nil:
		r.write("modified", modified)
	}
	r.out.WriteByte('}') // "versions" was written, so the object is open
}

// write adds one member to the document.
func (r *renderer) write(key string, v json.RawMessage) {
	if r.n == 0 {
		r.out.WriteByte('{')
	} else {
		r.out.WriteByte(',')
	}
	r.n++
	r.out.Write(quote(key))
	r.out.WriteByte(':')
	r.out.Write(v)
}

// object2json writes members as a JSON object, in their order.
func object2json(ms []member) json.RawMessage {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, m := range ms {
		if i > 0 {
			b.WriteByte(',')
		}
		b.Write(quote(m.key))
		b.WriteByte(':')
		b.Write(m.value)
	}
	b.WriteByte('}')
	return b.Bytes()
}

// quote returns s as a JSON string.
func quote(s string) json.RawMessage {
	b, _ := json.Marshal(s) // a string always marshals
	return b
}
