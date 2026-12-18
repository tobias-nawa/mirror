// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oidc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"time"
	"unicode/utf8"
)

// object is one JSON object with its members not yet decoded. Members are looked up by their exact name:
// encoding/json fills struct fields without regard to case, so a member "ISS" would fill a field meant for "iss".
type object map[string]json.RawMessage

// maxNumericDate is 9999-12-31T23:59:59Z, the last second that RFC 3339 can write. A later date is not a real
// expiry, and the bound keeps the conversion to int64 exact.
const maxNumericDate = 253402300799

// parseObject decodes data as exactly one JSON object. It refuses invalid UTF-8, a member name that appears twice,
// and anything after the object. RFC 7515 section 4 and RFC 7519 section 4 let a parser reject duplicate names;
// taking the last one, as encoding/json does, lets two readers of one token see different claims.
func parseObject(data []byte) (object, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, errors.New("not valid JSON")
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, errors.New("not a JSON object")
	}
	obj := object{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, errors.New("not valid JSON")
		}
		name, ok := tok.(string)
		if !ok {
			return nil, errors.New("not valid JSON")
		}
		if _, dup := obj[name]; dup {
			return nil, errors.New("a member name appears twice")
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, errors.New("not valid JSON")
		}
		obj[name] = bytes.TrimSpace(raw)
	}
	if _, err := dec.Token(); err != nil {
		return nil, errors.New("not valid JSON")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("data after the JSON object")
	}
	return obj, nil
}

// first returns the first byte of a member value, which tells its JSON type. A JSON null is a value of the wrong
// type for every member this package reads, never a missing member.
func first(raw json.RawMessage) byte {
	if len(raw) == 0 {
		return 0
	}
	return raw[0]
}

// decodeString decodes a JSON string. It refuses U+FFFD: encoding/json writes it in place of an invalid escape such
// as a lone surrogate, so two different values could decode to the same string.
func decodeString(raw json.RawMessage) (string, error) {
	if first(raw) != '"' {
		return "", errors.New("is not a string")
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", errors.New("is not a string")
	}
	if strings.ContainsRune(s, utf8.RuneError) {
		return "", errors.New("holds an invalid character")
	}
	return s, nil
}

// str returns an optional string member and whether it is present.
func (o object) str(name string) (string, bool, error) {
	raw, ok := o[name]
	if !ok {
		return "", false, nil
	}
	s, err := decodeString(raw)
	if err != nil {
		return "", true, fmt.Errorf("%s %w", name, err)
	}
	return s, true, nil
}

// reqStr returns a string member that must be present and not empty.
func (o object) reqStr(name string) (string, error) {
	s, ok, err := o.str(name)
	if err != nil {
		return "", err
	}
	if !ok || s == "" {
		return "", fmt.Errorf("%s is missing", name)
	}
	return s, nil
}

// strList returns an optional member that is an array of strings, and whether it is present.
func (o object) strList(name string) ([]string, bool, error) {
	raw, ok := o[name]
	if !ok {
		return nil, false, nil
	}
	if first(raw) != '[' {
		return nil, true, fmt.Errorf("%s is not a list of strings", name)
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, true, fmt.Errorf("%s is not a list of strings", name)
	}
	list := make([]string, 0, len(items))
	for _, item := range items {
		s, err := decodeString(item)
		if err != nil {
			return nil, true, fmt.Errorf("an entry of %s %w", name, err)
		}
		list = append(list, s)
	}
	return list, true, nil
}

// boolean returns an optional boolean member; a missing member is false.
func (o object) boolean(name string) (bool, error) {
	raw, ok := o[name]
	if !ok {
		return false, nil
	}
	switch string(raw) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, fmt.Errorf("%s is not true or false", name)
}

// numericDate returns an optional NumericDate member (RFC 7519 section 2: seconds since 1970, possibly with a
// fraction) and whether it is present.
func (o object) numericDate(name string) (time.Time, bool, error) {
	raw, ok := o[name]
	if !ok {
		return time.Time{}, false, nil
	}
	c := first(raw)
	if c != '-' && (c < '0' || c > '9') {
		return time.Time{}, true, fmt.Errorf("%s is not a number", name)
	}
	var v float64
	if err := json.Unmarshal(raw, &v); err != nil {
		return time.Time{}, true, fmt.Errorf("%s is not a number", name)
	}
	if v < 0 || v > maxNumericDate {
		return time.Time{}, true, fmt.Errorf("%s is out of range", name)
	}
	sec := math.Floor(v)
	nsec := math.Floor((v - sec) * 1e9)
	return time.Unix(int64(sec), int64(nsec)).UTC(), true, nil
}

// hasControl reports whether s holds a control character, which could break a log line or a header.
func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || (r >= 0x7f && r < 0xa0) {
			return true
		}
	}
	return false
}

// isVSChars reports whether s is not empty and holds only the visible characters and the space, %x20-7E. RFC 6749
// Appendix A uses this set for client_id, code, and state.
func isVSChars(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}
