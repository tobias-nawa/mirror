// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// loader holds the state of one Load call: the settings so far and the findings.
type loader struct {
	file    string
	s       *Settings
	errs    ErrorList
	stopped bool
	served  map[string]string // private namespace of a type -> the mirror that serves it
}

// add records findings. Past maxErrors it records a last line that says so and drops the rest, as Parse does.
func (l *loader) add(err error) {
	if err == nil {
		return
	}
	var list ErrorList
	var one *Error
	switch {
	case errors.As(err, &list):
	case errors.As(err, &one):
		list = ErrorList{one}
	default:
		list = ErrorList{{File: l.file, Msg: err.Error()}}
	}
	for _, e := range list {
		if l.stopped {
			return
		}
		if len(l.errs) == maxErrors {
			l.errs = append(l.errs, &Error{File: l.file, Pos: e.Pos,
				Msg: fmt.Sprintf("stopped after %d errors. Fix these and check the file again.", maxErrors)})
			l.stopped = true
			return
		}
		l.errs = append(l.errs, e)
	}
}

// at records a finding at the value of the first key in paths that the file sets, or for the whole file.
func (l *loader) at(msg string, paths ...string) {
	for _, p := range paths {
		if pos, ok := l.s.origin[p]; ok {
			l.add(&Error{File: l.file, Pos: pos, Msg: msg})
			return
		}
	}
	l.add(&Error{File: l.file, Msg: msg})
}

func (l *loader) warn(pos Pos, msg string) {
	l.s.warnings = append(l.s.warnings, &Error{File: l.file, Pos: pos, Msg: "warning: " + msg})
}

// tbl reads the keys of one table. path names the table in Settings.FromFile and in `mirror config show`, such as
// exemptions[2]; name names it in a message, such as exemptions, next to the line of the finding.
type tbl struct {
	l    *loader
	t    *Table
	path string
	name string
}

func (l *loader) table(t *Table, path string) tbl { return tbl{l: l, t: t, path: path, name: path} }

// sub returns the table under key, or ok false when the file does not have it.
func (r tbl) sub(key string) (tbl, bool) {
	t, ok, err := r.t.Table(key)
	if err != nil || !ok {
		r.l.add(err)
		return tbl{}, false
	}
	return tbl{l: r.l, t: t, path: join(r.path, quoteKey(key)), name: join(r.name, quoteKey(key))}, true
}

func join(prefix, key string) string {
	if prefix == "" {
		return key
	}
	return prefix + "." + key
}

// keys checks the keys of the table against allowed. A key of the table that is allowed only at another level is
// reported by the caller, so it is passed in elsewhere and gets its own message there.
func (r tbl) keys(allowed ...string) { r.l.add(r.t.CheckKeys(allowed...)) }

// fail records a finding at the value of key, or at the header of the table when the key is not set. The message
// starts with the key, such as "policy.cooldown must be ...".
func (r tbl) fail(key, format string, args ...any) {
	r.l.add(r.t.Errorf(key, "%s %s", join(r.name, key), fmt.Sprintf(format, args...)))
}

// mark records that the file sets key, at the position of its value.
func (r tbl) mark(key string) {
	r.l.s.origin[join(r.path, quoteKey(key))] = r.t.Errorf(key, "").Pos
}

func (r tbl) str(key string) (string, bool) {
	v, ok, err := r.t.Text(key)
	if err != nil || !ok {
		r.l.add(err)
		return "", false
	}
	r.mark(key)
	return v, true
}

// required reads a string that must be set and hold more than spaces.
func (r tbl) required(key string) string {
	if !r.t.Has(key) {
		r.fail(key, "is required. Add the key to the table.")
		return ""
	}
	v, ok := r.str(key)
	if ok && strings.TrimSpace(v) == "" {
		r.fail(key, "must not be empty.")
	}
	return v
}

func (r tbl) boolean(key string, dst *bool) bool {
	v, ok, err := r.t.Bool(key)
	if err != nil || !ok {
		r.l.add(err)
		return false
	}
	r.mark(key)
	*dst = v
	return true
}

func (r tbl) optBool(key string, dst **bool) {
	var v bool
	if r.boolean(key, &v) {
		*dst = &v
	}
}

func (r tbl) list(key string) ([]string, bool) {
	v, ok, err := r.t.List(key)
	if err != nil || !ok {
		r.l.add(err)
		return nil, false
	}
	r.mark(key)
	return v, true
}

// integer reads an integer from lo to hi.
func (r tbl) integer(key string, lo, hi int, dst *int) {
	v, ok, err := r.t.Int(key)
	if err != nil || !ok {
		r.l.add(err)
		return
	}
	if v < int64(lo) || v > int64(hi) {
		r.fail(key, "must be from %d to %d.", lo, hi)
		return
	}
	r.mark(key)
	*dst = int(v)
}

// span is the allowed range of a duration. A zero max means no upper end.
type span struct {
	min, max time.Duration
}

// duration reads a duration within s, as the reference writes the range.
func (r tbl) duration(key string, s span, dst *time.Duration) bool {
	v, ok := r.str(key)
	if !ok {
		return false
	}
	d, ok := parseDuration(v)
	switch {
	case !ok:
		r.fail(key, `must be a duration such as "3d": a whole number and m, h, or d, or "0".`)
	case d < s.min:
		r.fail(key, "must be at least %q.", formatDuration(s.min))
	case s.max > 0 && d > s.max:
		r.fail(key, "must be at most %q.", formatDuration(s.max))
	default:
		*dst = d
		return true
	}
	return false
}

func (r tbl) optDuration(key string, s span, dst **time.Duration) {
	var d time.Duration
	if r.duration(key, s, &d) {
		*dst = &d
	}
}

// size reads a size of at least lo.
func (r tbl) size(key string, lo Size, dst **Size) {
	v, ok := r.str(key)
	if !ok {
		return
	}
	z, ok := parseSize(v)
	switch {
	case !ok:
		r.fail(key, `must be a size such as "50GB": a whole number and MB, GB, TB, MiB, GiB, or TiB.`)
	case z < lo:
		r.fail(key, "must be at least %q.", lo.String())
	default:
		*dst = &z
	}
}

// oneOf reads a string that must be one of values.
func (r tbl) oneOf(key string, dst *string, values ...string) {
	v, ok := r.str(key)
	if !ok {
		return
	}
	for _, a := range values {
		if v == a {
			*dst = v
			return
		}
	}
	r.fail(key, "must be %s.", quoteAll(values, "or"))
}

// filePath reads a file or folder path.
func (r tbl) filePath(key string, dst *string) {
	v, ok := r.str(key)
	if !ok {
		return
	}
	if !validPath(v) {
		r.fail(key, "must be a path: not empty, at most 4096 bytes, without control characters.")
		return
	}
	*dst = v
}

// addrs reads a list of IP addresses with at least one entry and no entry twice.
func (r tbl) addrs(key string, dst *[]netip.Addr) {
	v, ok := r.list(key)
	if !ok {
		return
	}
	if len(v) == 0 {
		r.fail(key, "must name at least one address.")
		return
	}
	out := make([]netip.Addr, 0, len(v))
	for _, s := range v {
		a, ok := parseAddr(s)
		if !ok {
			r.fail(key, `must hold IP addresses such as "127.0.0.1" or "::1", without a host name, a port, or a zone.`)
			return
		}
		out = append(out, a)
	}
	if msg := checkAddrSet(out); msg != "" {
		r.fail(key, "%s", msg)
		return
	}
	*dst = out
}

// checkAddrSet refuses an address twice, and an unspecified address of a family next to another address of that
// family: both would listen on the same port, and the second listener fails at the start.
func checkAddrSet(list []netip.Addr) string {
	for i, a := range list {
		for _, b := range list[:i] {
			switch {
			case a == b:
				return "names an address twice. Remove one."
			case a.Is4() == b.Is4() && (a.IsUnspecified() || b.IsUnspecified()):
				return `names "0.0.0.0" or "::" next to another address of the same family. Keep one of them.`
			}
		}
	}
	return ""
}

func quoteAll(values []string, conj string) string {
	q := make([]string, len(values))
	for i, v := range values {
		q[i] = fmt.Sprintf("%q", v)
	}
	switch len(q) {
	case 1:
		return q[0]
	case 2:
		return q[0] + " " + conj + " " + q[1]
	}
	out := ""
	for i, s := range q[:len(q)-1] {
		if i > 0 {
			out += ", "
		}
		out += s
	}
	return out + ", " + conj + " " + q[len(q)-1]
}
