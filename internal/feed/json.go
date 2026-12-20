// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package feed

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode"
	"unicode/utf8"
)

// maxDepth is the deepest nesting of objects and arrays a record may have. The deepest MAL record in the OSV export
// of npm, PyPI, Go, crates.io, Maven, and NuGet had 9 levels on 2026-12-18.
const maxDepth = 32

// checkJSON accepts exactly one JSON value that is valid UTF-8, nests at most maxDepth levels, and has no object
// with the same key twice. encoding/json replaces invalid UTF-8 with U+FFFD and keeps the last of two equal keys
// without an error, so two readers of the same record could see different packages; this check refuses both.
func checkJSON(data []byte) error {
	if !utf8.Valid(data) {
		return errors.New("is not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	// UseNumber keeps a number as text: a large number in a database_specific block is valid JSON and must not
	// fail the float conversion.
	dec.UseNumber()
	if err := walkValue(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("has data after the JSON value")
	}
	return nil
}

// walkValue reads one value from dec. Objects and arrays are walked token by token, so the depth is checked before
// encoding/json allocates anything for a deeper level.
func walkValue(dec *json.Decoder, depth int) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("is not valid JSON: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	if depth >= maxDepth {
		return fmt.Errorf("nests deeper than %d levels", maxDepth)
	}
	if delim == '[' {
		for dec.More() {
			if err := walkValue(dec, depth+1); err != nil {
				return err
			}
		}
	} else if err := walkObject(dec, depth); err != nil {
		return err
	}
	if _, err := dec.Token(); err != nil {
		return fmt.Errorf("is not valid JSON: %w", err)
	}
	return nil
}

// walkObject reads the members of an object whose opening brace walkValue has read.
func walkObject(dec *json.Decoder, depth int) error {
	seen := map[string]struct{}{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("is not valid JSON: %w", err)
		}
		key, _ := tok.(string) // the decoder returns every object key as a string
		if _, dup := seen[key]; dup {
			return errors.New("has an object with a duplicate key")
		}
		seen[key] = struct{}{}
		if err := walkValue(dec, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// object is a JSON object whose members are looked up by their exact key. encoding/json matches struct fields
// without regard to case, so "ID" would fill the field of "id"; a map lookup has no such second spelling.
type object map[string]json.RawMessage

// decodeObject decodes raw as an object. null and every other type are errors.
func decodeObject(raw json.RawMessage, field string) (object, error) {
	if isNull(raw) {
		return nil, fmt.Errorf("%s is null, want an object", field)
	}
	var o object
	if err := json.Unmarshal(raw, &o); err != nil {
		return nil, fmt.Errorf("%s is not an object", field)
	}
	return o, nil
}

// str returns the string member key. A member that is absent gives "" and false; a member that is null or not a
// string is an error.
func (o object) str(key, field string) (string, bool, error) {
	raw, ok := o[key]
	if !ok {
		return "", false, nil
	}
	var s string
	if isNull(raw) || json.Unmarshal(raw, &s) != nil {
		return "", false, fmt.Errorf("%s.%s is not a string", field, key)
	}
	return s, true, nil
}

// list returns the array member key with at most max elements. An absent member gives an empty list.
func (o object) list(key, field string, limit int) ([]json.RawMessage, error) {
	raw, ok := o[key]
	if !ok {
		return nil, nil
	}
	var items []json.RawMessage
	if isNull(raw) || json.Unmarshal(raw, &items) != nil {
		return nil, fmt.Errorf("%s.%s is not an array", field, key)
	}
	if len(items) > limit {
		return nil, fmt.Errorf("%s.%s has %d elements, the limit is %d", field, key, len(items), limit)
	}
	return items, nil
}

// strings returns the array member key as strings, each checked by checkText with at most maxLen bytes.
func (o object) strings(key, field string, limit, maxLen int) ([]string, error) {
	items, err := o.list(key, field, limit)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(items))
	for i, raw := range items {
		var s string
		if isNull(raw) || json.Unmarshal(raw, &s) != nil {
			return nil, fmt.Errorf("%s.%s[%d] is not a string", field, key, i)
		}
		if err := checkText(s, maxLen); err != nil {
			return nil, fmt.Errorf("%s.%s[%d] %w", field, key, i, err)
		}
		out = append(out, s)
	}
	return out, nil
}

func isNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

// checkText refuses a name or version that is empty, longer than maxLen bytes, or holds a control character or
// U+FFFD. encoding/json turns an escaped lone surrogate into U+FFFD, so two different records could name the same
// package. Other non-ASCII letters stay: malicious NuGet packages use Cyrillic look-alike letters in their names,
// and the report has to name them as published.
func checkText(s string, maxLen int) error {
	if s == "" {
		return errors.New("is empty")
	}
	if len(s) > maxLen {
		return fmt.Errorf("is longer than %d bytes", maxLen)
	}
	for _, r := range s {
		if r == utf8.RuneError || unicode.IsControl(r) {
			return errors.New("holds a control character or U+FFFD")
		}
	}
	return nil
}
