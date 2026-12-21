// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package settings

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/tobias-nawa/mirror/internal/service"
)

// The bounds of SettingsPatch in api/openapi.yaml: 1 to 200 members, each name at most 400 bytes.
const (
	maxMembers = 200
	maxPath    = 400
	// maxListItems bounds a list value; the longest list of the config reference, such as
	// mirrors.<name>.upstream_file_hosts, holds far fewer.
	maxListItems = 1000
)

// Member is one member of a merge patch of the settings: the key path and its new value, which is a string, a bool,
// an int64, a list of strings, or nil to remove the value from the database.
type Member struct {
	Path  string
	Value any
}

// DecodePatch reads the members of a merge patch of the settings (RFC 7396, section 1) that
// apihttp.ReadMergePatchRaw read: one object of 1 to 200 members, no name twice, and as each value a string, true or
// false, a whole number, a list of strings, or null. An object as a value is refused: a key is named by its full
// path. A refusal names no text of the client. The members come back sorted by path.
func DecodePatch(body []byte) ([]Member, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, bad("the body must be one JSON object with one member per key path")
	}
	var out []Member
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, bad("the body is not valid JSON")
		}
		// Inside an object, encoding/json returns every name as a string.
		name, _ := tok.(string)
		switch {
		case name == "" || len(name) > maxPath:
			return nil, bad("a key path has 1 to " + strconv.Itoa(maxPath) + " bytes")
		case seen[name]:
			return nil, bad("the body names a key path twice; send each key once")
		case len(out) == maxMembers:
			return nil, bad("the body changes more than " + strconv.Itoa(maxMembers) + " keys; send several requests")
		}
		seen[name] = true
		v, err := readValue(dec)
		if err != nil {
			return nil, err
		}
		out = append(out, Member{Path: name, Value: v})
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, bad("the body is not valid JSON")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, bad("the body holds more than one JSON value; send one object")
	}
	if len(out) == 0 {
		return nil, bad("the body changes no key; name at least one key path")
	}
	slices.SortFunc(out, func(a, b Member) int { return strings.Compare(a.Path, b.Path) })
	return out, nil
}

// readValue reads the value of one member.
func readValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, bad("the body is not valid JSON")
	}
	switch v := tok.(type) {
	case nil, bool, string:
		return v, nil
	case json.Number:
		n, err := strconv.ParseInt(v.String(), 10, 64)
		if err != nil {
			return nil, bad("a number of the settings is a whole number from 0 to 9223372036854775807")
		}
		return n, nil
	case json.Delim:
		if v == '[' {
			return readList(dec)
		}
	}
	return nil, bad("an object is not a value of a key; name each key by its full path, such as policy.cooldown")
}

// readList reads a list of strings after its "[".
func readList(dec *json.Decoder) ([]string, error) {
	list := []string{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, bad("the body is not valid JSON")
		}
		s, ok := tok.(string)
		if !ok {
			return nil, bad("a list of the settings holds strings only")
		}
		if len(list) == maxListItems {
			return nil, bad("a list holds at most " + strconv.Itoa(maxListItems) + " entries")
		}
		list = append(list, s)
	}
	if _, err := dec.Token(); err != nil {
		return nil, bad("the body is not valid JSON")
	}
	return list, nil
}

// bad is an invalid-request about the body as a whole.
func bad(msg string) error { return service.InvalidBody(msg) }
