// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Line is one setting as `mirror config show` prints it: the path of the key, its value as the file writes it, and
// where the value comes from: "file" or "default".
type Line struct {
	Key    string
	Value  string
	Source string
}

// Value texts for a key without a value.
const (
	valueNotSet = "not set"
	valueEmpty  = "empty"
)

// Lines returns every setting in force, one per key, in the order of the config reference. Below the global level,
// a key that is not set is left out: the level above applies. A secret reference is printed as the reference; the
// settings hold no secret. repository.public_url shows the address in force, which is derived when the file does
// not set it (RepositoryURL).
func (s *Settings) Lines() []Line {
	w := &walker{origin: s.origin}
	w.fields("", reflect.ValueOf(s).Elem(), false)
	for _, t := range packageTypes {
		w.builtins(s, t)
	}
	for i, l := range w.lines {
		if l.Key == "repository.public_url" && l.Value == valueNotSet {
			w.lines[i].Value = quoteIfSet(s.RepositoryURL())
		}
	}
	return w.lines
}

type walker struct {
	origin map[string]Pos
	lines  []Line
}

func (w *walker) emit(key, value string) {
	source := "default"
	if _, ok := w.origin[key]; ok {
		source = "file"
	}
	w.lines = append(w.lines, Line{Key: key, Value: value, Source: source})
}

// builtins adds the built-in values per package type that apply where no level sets the key.
func (w *walker) builtins(s *Settings, typ string) {
	p := "types." + typ
	ts := s.Types[typ]
	if typ == "npm" && ts.Policy.InstallScripts == "" {
		w.emit(p+".policy.install_scripts", quoteString(DefaultInstallScripts))
	}
	if slices.Contains(listedTypes, typ) && ts.MaxListedPackages == nil {
		w.emit(p+".max_listed_packages", strconv.Itoa(DefaultMaxListedPackages))
	}
	if typ == "apt" && ts.MaxIndexPaths == nil {
		w.emit(p+".max_index_paths", strconv.Itoa(DefaultMaxIndexPaths))
	}
	c := typeCache[typ]
	if ts.Cache.MaxArtifactSize == nil && s.Cache.MaxArtifactSize == nil {
		w.emit(p+".cache.max_artifact_size", quoteString(c.maxArtifact.String()))
	}
	if ts.Cache.MetadataTTL == nil && s.Cache.MetadataTTL == nil {
		w.emit(p+".cache.metadata_ttl", quoteString(formatDuration(c.ttl)))
	}
}

// fields walks the exported fields of a struct that have a key tag. sparse leaves out keys without a value.
func (w *walker) fields(prefix string, v reflect.Value, sparse bool) {
	t := v.Type()
	for i := range t.NumField() {
		f := t.Field(i)
		switch {
		case !f.IsExported():
		case f.Anonymous:
			w.fields(prefix, v.Field(i), sparse)
		case prefix == "policy" && !policyLevels[f.Tag.Get("key")][levelGlobal]:
			// [policy] shows only the keys that the global level can hold.
		case f.Tag.Get("key") != "":
			w.value(join(prefix, f.Tag.Get("key")), f.Tag.Get("sub"), v.Field(i), sparse)
		}
	}
}

// value writes one value. sub is a table name between a map key and its value, as in packages."<name>".policy.
func (w *walker) value(key, sub string, v reflect.Value, sparse bool) {
	if text, ok := scalar(v); ok {
		switch {
		case text != "" && (text != "[]" || !sparse):
			w.emit(key, text)
		case !sparse:
			w.emit(key, valueNotSet)
		}
		return
	}
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			w.value(key, sub, v.Elem(), sparse)
		} else if !sparse {
			w.emit(key, valueNotSet)
		}
	case reflect.Struct:
		w.fields(key, v, sparse)
	case reflect.Map:
		w.mapValue(key, sub, v, sparse)
	case reflect.Slice:
		if v.Len() == 0 && !sparse {
			w.emit(key, valueEmpty)
		}
		for i := range v.Len() {
			w.fields(fmt.Sprintf("%s[%d]", key, i), v.Index(i), true)
		}
	}
}

func (w *walker) mapValue(key, sub string, v reflect.Value, sparse bool) {
	if v.Len() == 0 && !sparse {
		w.emit(key, valueEmpty)
	}
	names := make([]string, 0, v.Len())
	for _, k := range v.MapKeys() {
		names = append(names, k.String())
	}
	slices.Sort(names)
	for _, name := range names {
		path := join(key, quoteKey(name))
		if sub != "" {
			path = join(path, sub)
		}
		w.value(path, "", v.MapIndex(reflect.ValueOf(name)), true)
	}
}

// scalar writes a value that is one key of the file. ok is false for a table, a map, or a list of tables; text is
// empty for a value that is not set.
func scalar(v reflect.Value) (text string, ok bool) {
	switch x := v.Interface().(type) {
	case time.Duration:
		return quoteString(formatDuration(x)), true
	case Size:
		return quoteString(x.String()), true
	case Percent:
		return quoteString(strconv.Itoa(int(x)) + "%"), true
	case time.Time:
		return quoteString(x.Format(time.RFC3339)), true
	case DryRunEnd:
		if x.Never {
			return quoteString("never"), true
		}
		return quoteString(x.Time.Format(time.RFC3339)), true
	case SecretRef:
		return quoteIfSet(x.String()), true
	case []netip.Addr:
		return formatList(x, func(a netip.Addr) string { return a.String() }), true
	case []netip.Prefix:
		return formatList(x, prefixString), true
	case []string:
		return formatList(x, func(s string) string { return s }), true
	case bool:
		return strconv.FormatBool(x), true
	case int:
		return strconv.Itoa(x), true
	}
	if v.Kind() == reflect.String {
		return quoteIfSet(v.String()), true
	}
	return "", false
}

func quoteIfSet(s string) string {
	if s == "" {
		return ""
	}
	return quoteString(s)
}

// prefixString writes a prefix of the full length as the address that the file can write for it.
func prefixString(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// formatList writes a list as TOML.
func formatList[T any](list []T, str func(T) string) string {
	q := make([]string, len(list))
	for i, x := range list {
		q[i] = quoteString(str(x))
	}
	return "[" + strings.Join(q, ", ") + "]"
}
