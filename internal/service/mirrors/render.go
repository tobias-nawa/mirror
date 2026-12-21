// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package mirrors

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
)

// A mirror of the database is checked by the rules of the config file, as at the start (MirrorCreate of
// api/openapi.yaml): its keys are written as the table [mirrors.<name>] of a file, below the levels that it
// inherits from, and the file is loaded by config.Load. A finding names the line of a key, and so the member of the
// request. No rule is written twice, so the API cannot take a mirror that the start would refuse.

// document is a config file written for the check, with the JSON pointer of the member that each line holds.
type document struct {
	b        strings.Builder
	pointers []string
}

// line adds one line and the pointer of the member it holds; "" for a line that holds no member of the request.
func (d *document) line(text, pointer string) {
	d.b.WriteString(text)
	d.b.WriteByte('\n')
	d.pointers = append(d.pointers, pointer)
}

// pointer is the member of the line n, counted from 1.
func (d *document) pointer(n int) string {
	if n < 1 || n > len(d.pointers) {
		return ""
	}
	return d.pointers[n-1]
}

// render writes the keys k of the mirror name, below the levels of cur that a mirror inherits from: the global
// cooldown and the cooldown and private namespaces of its package type, each with its reason. The check of a shorter
// cooldown and of a private namespace then compares with the values in force.
func render(cur *config.Settings, name string, k Keys) *document {
	d := &document{}
	d.line("version = 1", "")
	writeLevel(d, "policy", cur.Policy)
	writeCache(d, "cache", cur.Cache, true)
	for _, t := range slices.Sorted(maps.Keys(cur.Types)) {
		ts := cur.Types[t]
		if t == k.text("type") {
			if len(ts.PrivateNamespaces) > 0 {
				d.line("[types."+t+"]", "")
				d.line("private_namespaces = "+tomlValue(ts.PrivateNamespaces), "")
			}
			writeLevel(d, "types."+t+".policy", ts.Policy)
		}
		writeCache(d, "types."+t+".cache", ts.Cache, false)
	}
	tables := map[string][]string{}
	for _, key := range k.sorted() {
		table, leaf := "", key
		if i := strings.LastIndex(key, "."); i >= 0 {
			table, leaf = key[:i], key[i+1:]
		}
		tables[table] = append(tables[table], leaf)
	}
	names := make([]string, 0, len(tables))
	for t := range tables {
		names = append(names, t)
	}
	slices.Sort(names)
	for _, t := range names {
		header := "mirrors." + name
		if t != "" {
			header += "." + t
		}
		d.line("["+header+"]", pointerOf(t, ""))
		for _, leaf := range tables[t] {
			key := leaf
			if t != "" {
				key = t + "." + leaf
			}
			if key == "upstream_ca_pem" {
				continue
			}
			d.line(leaf+" = "+tomlValue(k[key]), pointerOf(t, leaf))
		}
	}
	return d
}

// writeCache writes the sizes of the cache of a level above the mirror that the check of max_size compares: the
// mirror inherits them, and every package type is checked against the global max_size. global adds max_size.
func writeCache(d *document, header string, c config.Cache, global bool) {
	var lines []string
	if global && c.MaxSize != nil {
		lines = append(lines, "max_size = "+tomlValue(c.MaxSize.String()))
	}
	if c.MaxArtifactSize != nil {
		lines = append(lines, "max_artifact_size = "+tomlValue(c.MaxArtifactSize.String()))
	}
	if len(lines) == 0 {
		return
	}
	d.line("["+header+"]", "")
	for _, l := range lines {
		d.line(l, "")
	}
}

// writeLevel writes the cooldown of a level above the mirror and its reason, when the level sets one.
func writeLevel(d *document, header string, p config.Policy) {
	if p.Cooldown == nil {
		return
	}
	d.line("["+header+"]", "")
	d.line("cooldown = "+tomlValue(config.FormatDuration(*p.Cooldown)), "")
	if p.Reason != "" {
		d.line("reason = "+tomlValue(p.Reason), "")
	}
}

// pointerOf is the JSON pointer of the key leaf in table, or of the table when leaf is empty. A key of a package is
// no member of a request, so it has none.
func pointerOf(table, leaf string) string {
	switch {
	case table == "" && leaf == "":
		return ""
	case table == "":
		return "/" + leaf
	case table != "policy" && table != "cache":
		return ""
	case leaf == "":
		return "/" + table
	}
	return "/" + table + "/" + leaf
}

// tomlValue writes a string, a bool, or a list of strings as a value of the config file.
func tomlValue(v any) string {
	switch x := v.(type) {
	case bool:
		return strconv.FormatBool(x)
	case []string:
		parts := make([]string, len(x))
		for i, s := range x {
			parts[i] = tomlString(s)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case string:
		return tomlString(x)
	}
	// No key holds another type; the loader refuses the empty value.
	return ""
}

// tomlString writes s as a TOML basic string (TOML 1.0.0, "String"): a quote and a backslash are escaped, and a
// character that is not printed, such as a control, as \uXXXX or \UXXXXXXXX, so a value cannot end its line.
func tomlString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r > 0xffff && !unicode.IsPrint(r):
			fmt.Fprintf(&b, `\U%08X`, r)
		case r != ' ' && !unicode.IsPrint(r):
			fmt.Fprintf(&b, `\u%04X`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// load checks the keys k of the mirror name by the rules of the config file, below the levels of cur, and returns
// the mirror. A finding is an invalid-request with the member of each finding; its text repeats no value.
func load(cur *config.Settings, name string, k Keys) (*config.Mirror, error) {
	d := render(cur, name, k)
	s, err := config.Load("mirrors."+name, []byte(d.b.String()))
	if err == nil {
		m := s.Mirrors[name]
		if m == nil {
			return nil, service.Invalid("/name", "the mirror has no keys; send type and upstream")
		}
		m.Database, m.UpstreamCAPEM = true, k.text("upstream_ca_pem")
		return m, nil
	}
	var list config.ErrorList
	if !errors.As(err, &list) || len(list) == 0 {
		return nil, service.Invalid("", "the keys of the mirror do not pass the checks of the config file")
	}
	p := &service.Problem{Code: service.ProblemInvalidRequest,
		Detail: "the keys of the mirror do not pass the checks of the config file: " + list[0].Msg}
	for _, e := range list {
		if ptr := d.pointer(e.Line); ptr != "" {
			p.Errors = append(p.Errors, service.FieldError{Pointer: ptr, Message: e.Msg})
		}
	}
	return nil, p
}
