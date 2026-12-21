// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"fmt"
	"strings"
)

// entry returns a reader for entry i of a [[list]].
func (l *loader) entry(t *Table, key string, i int) tbl {
	return tbl{l: l, t: t, path: fmt.Sprintf("%s[%d]", key, i), name: key}
}

// loadExemptions reads [[exemptions]] or [[malware_releases]]. Every key is required, and an entry names one exact
// version on one mirror that the file defines (docs/use/config-reference.md, Exemptions).
func (l *loader) loadExemptions(root tbl, key string, dst *[]Exemption) {
	list, ok, err := root.t.Tables(key)
	if err != nil || !ok {
		l.add(err)
		return
	}
	if key == "malware_releases" && len(list) > 0 && !*l.s.Policy.AllowMalwareRelease {
		l.add(&Error{File: l.file, Pos: list[0].Pos(), Msg: "[[malware_releases]] needs allow_malware_release = " +
			"true under [policy]. Set it, or remove the entries."})
		return
	}
	seen := map[string]bool{}
	for i, t := range list {
		r := l.entry(t, key, i)
		r.keys("mirror", "package", "version", "owner", "reason", "expires")
		e := Exemption{
			Mirror:  r.mirrorName(),
			Package: r.packageName(),
			Version: r.version(true),
			Owner:   r.required("owner"),
			Reason:  r.required("reason"),
			pos:     t.Pos(),
		}
		if !r.t.Has("expires") {
			r.fail("expires", "is required: an entry without an end would stay in force unnoticed. Add a time.")
		} else if v, ok := r.str("expires"); ok {
			var valid bool
			if e.Expires, valid = parseTime(v); !valid {
				r.fail("expires", `must be a time with a zone, such as "2026-12-19T00:00:00Z".`)
			}
		}
		r.auditText("owner", e.Owner)
		r.auditText("reason", e.Reason)
		r.unique(seen, e.Mirror, e.Package, e.Version)
		*dst = append(*dst, e)
	}
}

// unique reports an entry that names the same mirror, package, and version as an earlier one.
func (r tbl) unique(seen map[string]bool, parts ...string) {
	k := strings.Join(parts, "\x00")
	if seen[k] {
		r.l.add(&Error{File: r.l.file, Pos: r.t.Pos(), Msg: "the entry is listed twice in [[" + r.name + "]]. " +
			"Remove one."})
	}
	seen[k] = true
}

// mirrorName reads the key mirror of an entry: a mirror that the file defines. A file that passed the check must
// not stop the start, and the check opens no database (docs/concepts/07-configuration.md, Which value wins).
func (r tbl) mirrorName() string {
	name := r.required("mirror")
	if name != "" && r.l.s.Mirrors[name] == nil {
		r.fail("mirror", "names a mirror that the file does not define. Add its [mirrors.<name>] table, or add "+
			"the entry in the admin web UI.")
	}
	return name
}

// packageName reads the key package of an entry: one exact name.
func (r tbl) packageName() string {
	name := r.required("package")
	if name != "" && !validName(name, false) {
		r.fail("package", "must be one exact package name, without spaces and without *.")
	}
	r.l.asciiName(r.t.Pos(), name)
	return name
}

// version reads the key version of an entry: one exact version.
func (r tbl) version(required bool) string {
	if !required && !r.t.Has("version") {
		return ""
	}
	v := r.required("version")
	if v != "" && !validVersion(v) {
		r.fail("version", "must be one exact version, without a range or a pattern.")
	}
	return v
}

func (l *loader) loadPins(root tbl) {
	list, ok, err := root.t.Tables("pins")
	if err != nil || !ok {
		l.add(err)
		return
	}
	seen := map[string]bool{}
	for i, t := range list {
		r := l.entry(t, "pins", i)
		r.keys("mirror", "package", "version")
		p := Pin{Mirror: r.mirrorName(), Package: r.packageName(), Version: r.version(false)}
		if m := l.s.Mirrors[p.Mirror]; m != nil && firstNonEmpty(m.Cache.Mode, l.s.Cache.Mode) == "off" {
			r.fail("mirror", `names a mirror whose cache.mode is "off", which stores nothing to pin. Remove the `+
				"pin, or change the mode.")
		}
		r.unique(seen, p.Mirror, p.Package, p.Version)
		l.s.Pins = append(l.s.Pins, p)
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
