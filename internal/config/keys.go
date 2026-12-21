// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"time"
)

// KeyType is the type of the value of a key, as the admin API reads and writes it (docs/concepts/08-api.md,
// "Requests and answers").
type KeyType int

// The types of a key.
const (
	// TypeString is a string: a text, a duration, a size, a percent, or a time.
	TypeString KeyType = iota + 1
	TypeInt
	TypeBool
	// TypeList is a list of strings.
	TypeList
	// TypePath is a path on the host. Only the config file sets it (docs/concepts/07-configuration.md, Secrets).
	TypePath
	// TypeSecret is a secret reference.
	TypeSecret
	// TypeEntries is a list that is merged by entry, which the admin API changes through a route of its own.
	TypeEntries
)

// The kinds and classes of a key (docs/use/config-reference.md, How a change takes effect).
const (
	KindNode     = "node"
	KindAgreed   = "agreed"
	ClassLive    = "live"
	ClassReload  = "reload"
	ClassRestart = "restart"
)

// nodeTables are the tables of the start settings of a node: they exist only in its file.
var nodeTables = []string{"version", "storage", "database", "repository", "user", "admin", "tls", "log", "metrics",
	"host"}

// Key is one key of the config reference, named by its path, such as mirrors.npmjs.policy.cooldown.
type Key struct {
	// Path is the path as `mirror config show` prints it; Names are its parts, without quotes.
	Path  string
	Names []string
	Type  KeyType
	// Kind is KindNode or KindAgreed; Class is how a change takes effect.
	Kind, Class string
}

// Table returns the table of the key that decides who may change it: "policy" for a [policy] table at any level,
// "cache" for a [cache] table at any level, "mirror" for the other keys of a mirror, "types" for the other keys of a
// package type, and the top table for the rest, such as "feed" or "oidc".
func (k Key) Table() string {
	for _, name := range k.Names[:len(k.Names)-1] {
		if name == "policy" || name == "cache" {
			return name
		}
	}
	switch k.Names[0] {
	case "mirrors":
		return "mirror"
	}
	return k.Names[0]
}

// ErrUnknownKey means a path names no key of the config reference.
var ErrUnknownKey = errors.New("no key of the config reference has this path")

// maxKeyPath bounds a path: the maxLength of a member name of SettingsPatch in api/openapi.yaml.
const maxKeyPath = 400

// ParseKey reads the path of a key as `mirror config show` prints it: names joined by dots, each bare or in double
// quotes as TOML writes a key. A path in another spelling, such as a bare name in quotes, is refused, so a key has
// one path. The error never repeats the path.
func ParseKey(path string) (Key, error) {
	if len(path) == 0 || len(path) > maxKeyPath {
		return Key{}, fmt.Errorf("a key path has 1 to %d bytes", maxKeyPath)
	}
	p := &parser{name: "key", data: []byte(path), lim: defaultLimits, line: 1}
	names, perr := p.headerPath()
	if perr != nil || !p.eof() {
		return Key{}, errors.New("the key path is not names joined by dots, each bare or in double quotes")
	}
	if joinPath(names) != path {
		return Key{}, errors.New("the key path is not written as the config reference writes it: names in quotes " +
			"only where a bare name cannot hold them, no spaces")
	}
	typ, err := keyType(reflect.TypeFor[Settings](), names)
	if err != nil {
		return Key{}, err
	}
	k := Key{Path: path, Names: names, Type: typ, Kind: KindAgreed, Class: ClassLive}
	if slices.Contains(nodeTables, names[0]) {
		k.Kind, k.Class = KindNode, ClassReload
		if restartKeys[path] {
			k.Class = ClassRestart
		}
	}
	return k, nil
}

// leafTypes are the Go types of a value of one key. A struct among them, such as time.Time, is one value.
var leafTypes = map[reflect.Type]KeyType{
	reflect.TypeFor[string]():         TypeString,
	reflect.TypeFor[TLSMode]():        TypeString,
	reflect.TypeFor[time.Duration]():  TypeString,
	reflect.TypeFor[Size]():           TypeString,
	reflect.TypeFor[Percent]():        TypeString,
	reflect.TypeFor[time.Time]():      TypeString,
	reflect.TypeFor[DryRunEnd]():      TypeString,
	reflect.TypeFor[bool]():           TypeBool,
	reflect.TypeFor[int]():            TypeInt,
	reflect.TypeFor[[]string]():       TypeList,
	reflect.TypeFor[[]netip.Addr]():   TypeList,
	reflect.TypeFor[[]netip.Prefix](): TypeList,
	reflect.TypeFor[SecretRef]():      TypeSecret,
	reflect.TypeFor[[]Rule]():         TypeEntries,
	reflect.TypeFor[[]Exemption]():    TypeEntries,
	reflect.TypeFor[[]Pin]():          TypeEntries,
}

// keyType follows names through the struct t by the key tags of its fields, and returns the type of the value at
// the end. A map takes one name as its key, and the name of its sub tag after it.
func keyType(t reflect.Type, names []string) (KeyType, error) {
	for i := 0; i < len(names); i++ {
		f, ok := fieldByKey(t, names[i])
		if !ok {
			return 0, ErrUnknownKey
		}
		ft := f.Type
		if ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		if ft.Kind() == reflect.Map {
			i++
			if i == len(names) || names[i] == "" {
				return 0, ErrUnknownKey
			}
			if sub := f.Tag.Get("sub"); sub != "" {
				if i++; i == len(names) || names[i] != sub {
					return 0, ErrUnknownKey
				}
			}
			if ft = ft.Elem(); ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
		}
		if typ, ok := leafTypes[ft]; ok {
			if i != len(names)-1 {
				return 0, ErrUnknownKey
			}
			return tagged(typ, f.Tag.Get("kind")), nil
		}
		if ft.Kind() != reflect.Struct || i == len(names)-1 {
			return 0, ErrUnknownKey
		}
		t = ft
	}
	return 0, ErrUnknownKey
}

// tagged returns the type that the kind tag of a field names in place of typ.
func tagged(typ KeyType, kind string) KeyType {
	switch kind {
	case "path":
		return TypePath
	case "entries":
		return TypeEntries
	}
	return typ
}

// fieldByKey returns the field of the struct t whose key tag is name, also in an embedded struct.
func fieldByKey(t reflect.Type, name string) (reflect.StructField, bool) {
	for i := range t.NumField() {
		f := t.Field(i)
		switch {
		case !f.IsExported():
		case f.Anonymous:
			if inner, ok := fieldByKey(f.Type, name); ok {
				return inner, true
			}
		case f.Tag.Get("key") == name:
			return f, true
		}
	}
	return reflect.StructField{}, false
}

// ValueText returns v, a value of JSON (a string, a bool, an integer, or a list of strings), as the config file
// writes a value of a key of the type typ. A value of another type is refused, and nothing is converted.
func ValueText(typ KeyType, v any) (string, error) {
	switch typ {
	case TypeString, TypeSecret:
		if s, ok := v.(string); ok {
			return quoteString(s), nil
		}
		return "", errors.New("the value must be a string")
	case TypeBool:
		if b, ok := v.(bool); ok {
			return fmt.Sprint(b), nil
		}
		return "", errors.New("the value must be true or false")
	case TypeInt:
		if n, ok := v.(int64); ok && n >= 0 {
			return fmt.Sprint(n), nil
		}
		return "", errors.New("the value must be a whole number, 0 or more")
	case TypeList:
		if list, ok := v.([]string); ok {
			return formatList(list, func(s string) string { return s }), nil
		}
		return "", errors.New("the value must be a list of strings")
	}
	return "", errors.New("the key cannot be set here")
}

// ValueOf reads a value as `mirror config show` prints it and returns it for JSON: a string, an int64, a bool, or a
// list of strings, nil for a key that is not set, and an empty list for an empty list or table.
func ValueOf(text string) (any, error) {
	switch text {
	case valueNotSet:
		return nil, nil
	case valueEmpty:
		return []string{}, nil
	}
	doc, err := parse("value", []byte("v = "+text+"\n"), defaultLimits)
	if err != nil {
		return nil, errors.New("the value is not a value of the config file")
	}
	e := doc.root.entries["v"]
	switch e.val.kind {
	case kindString:
		return e.val.str, nil
	case kindInt:
		return e.val.num, nil
	case kindBool:
		return e.val.flag, nil
	}
	return append([]string{}, e.val.list...), nil
}

// QuoteKey writes one name of a key path as `mirror config show` writes it: bare when it can be, else in double
// quotes.
func QuoteKey(name string) string { return quoteKey(name) }

// Change is one key whose value differs between two settings, with both values as `mirror config show` prints
// them. A value is never a secret: a secret reference prints as the reference.
type Change struct {
	Key string
	Old string
	New string
	// Restart is true for a key of the class restart: a running mirror does not change it
	// (docs/use/config-reference.md, How a change takes effect).
	Restart bool
}

// restartKeys are the keys of the class restart. The storage folder, the database, the CA, and the local socket are
// opened once, at the start; every other key changes with a reload.
var restartKeys = map[string]bool{
	"storage.dir":       true,
	"database.path":     true,
	"database.key_file": true,
	"tls.ca_dir":        true,
	"host.socket_dir":   true,
	"host.group":        true,
	"host.service":      true,
}

// maxChangeValue bounds a value in a Change. A list of names on one line can hold most of a config file of
// MaxFileSize; the audit log entry of a reload and the answer to the command must stay small, so a longer value is
// shown by its size and the start of its SHA-256 hash, which still tells two values apart.
const maxChangeValue = 1024

// Diff returns every key whose value differs from old to next: first in the order of next, then the keys that only
// old has. A key that one side does not have counts as "not set" there.
func Diff(old, next *Settings) []Change {
	before := map[string]string{}
	oldLines := old.Lines()
	for _, l := range oldLines {
		before[l.Key] = l.Value
	}
	var out []Change
	seen := map[string]bool{}
	for _, l := range next.Lines() {
		seen[l.Key] = true
		prev, ok := before[l.Key]
		if !ok {
			prev = valueNotSet
		}
		if prev != l.Value {
			out = append(out, change(l.Key, prev, l.Value))
		}
	}
	for _, l := range oldLines {
		if !seen[l.Key] && l.Value != valueNotSet {
			out = append(out, change(l.Key, l.Value, valueNotSet))
		}
	}
	return out
}

func change(key, old, next string) Change {
	return Change{Key: key, Old: shortValue(old), New: shortValue(next), Restart: restartKeys[key]}
}

// shortValue returns v, or for a value over maxChangeValue bytes its size and the start of its hash.
func shortValue(v string) string {
	if len(v) <= maxChangeValue {
		return v
	}
	sum := sha256.Sum256([]byte(v))
	return fmt.Sprintf("(%d bytes, sha256 %s)", len(v), hex.EncodeToString(sum[:8]))
}
