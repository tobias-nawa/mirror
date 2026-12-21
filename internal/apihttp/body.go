// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package apihttp

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// The problem codes of a request body (docs/use/api-problems.md).
const (
	CodeRequestTooLarge      = "request-too-large"
	CodeUnsupportedMediaType = "unsupported-media-type"
)

// MaxBody is the largest request body the API reads: 1 MiB, the MaxBodyBytes of every port of internal/server
// (docs/concepts/08-api.md, "Limits").
const MaxBody = 1 << 20

// maxDepth bounds the nesting of objects and arrays in a body; no schema of the API nests deeper than a few levels.
const maxDepth = 32

// memberName is the form of every member name of a request body in api/openapi.yaml. encoding/json matches a name
// to a field without regard to case; with lower-case names only, a name matches only its own field.
var memberName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// BodyError is a request body that the API refuses: Code is invalid-request, request-too-large, or
// unsupported-media-type, and Pointer names the member for invalid-request when one is known.
type BodyError struct {
	Code, Detail, Pointer string
}

func (e *BodyError) Error() string { return e.Code + ": " + e.Detail }

func invalidBody(pointer, detail string) error {
	return &BodyError{Code: CodeInvalidRequest, Detail: detail, Pointer: pointer}
}

// ReadJSON decodes the body of r into dst by the rules of docs/concepts/08-api.md, "Requests and answers": the type
// application/json, UTF-8, at most MaxBody bytes, one JSON value, no member name twice, no unknown member, and no
// value of another type. Nothing is converted. A refused body gives a *BodyError, whose detail holds no text of the
// client.
func ReadJSON(r *http.Request, dst any) error {
	return readBody(r, dst, "application/json")
}

// ReadMergePatch decodes a JSON merge patch (RFC 7396, section 1) by the rules of ReadJSON, with the type
// application/merge-patch+json that a PATCH of the API takes (docs/concepts/08-api.md, "Requests and answers").
func ReadMergePatch(r *http.Request, dst any) error {
	return readBody(r, dst, "application/merge-patch+json")
}

// ReadMergePatchNulls decodes a JSON merge patch like ReadMergePatch, but a member at the top of the object may be
// null, which removes its value (RFC 7396, section 2). It returns the names of the null members, each once;
// encoding/json leaves their fields of dst as they are, and an unknown member is refused even when it is null. A
// null below the top is refused: no patch of the schema takes one there.
func ReadMergePatchNulls(r *http.Request, dst any) ([]string, error) {
	nulls := []string{}
	err := readBodyNulls(r, dst, "application/merge-patch+json", &nulls)
	return nulls, err
}

func readBody(r *http.Request, dst any, mediaType string) error {
	return readBodyNulls(r, dst, mediaType, nil)
}

// readBodyNulls is readBody; with nulls, a null member at the top of the object is allowed and its name added.
func readBodyNulls(r *http.Request, dst any, mediaType string, nulls *[]string) error {
	body, err := readRaw(r, mediaType)
	if err != nil {
		return err
	}
	return decodeJSON(body, dst, nulls)
}

// ReadMergePatchRaw reads a JSON merge patch whose member names are key paths of the config, such as
// mirrors.npmjs.policy.cooldown, which the form of ReadJSON refuses. It checks what ReadMergePatch checks before
// the members: the type, the size, an object, UTF-8, and no half of a surrogate pair. The caller decodes the members
// with rules of its own.
func ReadMergePatchRaw(r *http.Request) ([]byte, error) {
	body, err := readRaw(r, "application/merge-patch+json")
	if err != nil {
		return nil, err
	}
	if err := checkText(body); err != nil {
		return nil, err
	}
	return body, nil
}

// readRaw reads the body of r with the type mediaType and at most MaxBody bytes.
func readRaw(r *http.Request, mediaType string) ([]byte, error) {
	if err := checkMediaType(r.Header.Values("Content-Type"), mediaType); err != nil {
		return nil, err
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge) || len(body) > MaxBody:
		return nil, &BodyError{Code: CodeRequestTooLarge, Detail: "the body is larger than 1 MiB; send less"}
	case err != nil:
		return nil, invalidBody("", "the body cannot be read; send it again")
	}
	return body, nil
}

// checkMediaType allows one Content-Type, want, with no parameter but charset=utf-8.
func checkMediaType(values []string, want string) error {
	refused := &BodyError{Code: CodeUnsupportedMediaType,
		Detail: "the body must have the type " + want + " in UTF-8; set Content-Type: " + want}
	if len(values) != 1 {
		return refused
	}
	typ, params, err := mime.ParseMediaType(values[0])
	if err != nil || typ != want {
		return refused
	}
	for k, v := range params {
		if k != "charset" || !strings.EqualFold(v, "utf-8") {
			return refused
		}
	}
	return nil
}

// BodyTime reads the member at pointer of a body as a Time of the schema: RFC 3339 in UTC with Z. An empty value is
// the zero time, for a member that the body left out; the operation decides whether it is required.
func BodyTime(pointer, v string) (time.Time, error) {
	if v == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339Nano, v)
	if err != nil || !strings.HasSuffix(v, "Z") {
		return time.Time{}, invalidBody(pointer, "the value must be a time in RFC 3339 in UTC with Z, such as "+
			"2026-12-18T14:05:00Z")
	}
	return t.UTC(), nil
}

// decodeJSON checks the form of body and then decodes it into dst.
func decodeJSON(body []byte, dst any, nulls *[]string) error {
	if err := checkText(body); err != nil {
		return err
	}
	if err := checkMembers(body, nulls); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return decodeFailed(err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return invalidBody("", "the body holds more than one JSON value; send one object")
	}
	return nil
}

// checkText checks that body is an object in UTF-8 without half of a surrogate pair.
func checkText(body []byte) error {
	// Every request body of the schema is an object; null would decode into nothing and change nothing.
	if trimmed := bytes.TrimSpace(body); len(trimmed) == 0 || trimmed[0] != '{' {
		return invalidBody("", "the request needs a JSON object as its body")
	}
	// encoding/json puts U+FFFD in place of a byte that is not UTF-8; the API refuses such a body instead.
	if !utf8.Valid(body) {
		return invalidBody("", "the body is not UTF-8")
	}
	if unpairedSurrogate(body) {
		return invalidBody("", "the body escapes half of a UTF-16 surrogate pair; send the character as UTF-8")
	}
	return nil
}

// decodeFailed turns an error of encoding/json into a BodyError. The message of encoding/json quotes the client, so
// only the path of a member goes back, and only after checkMembers allowed its names.
func decodeFailed(err error) error {
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &typeErr) {
		pointer := ""
		if typeErr.Field != "" {
			pointer = "/" + strings.ReplaceAll(typeErr.Field, ".", "/")
		}
		return invalidBody(pointer, "a value has another type than the schema says")
	}
	// checkMembers allowed only names of the form of memberName, so the name of an unknown member is no free text.
	if name, ok := strings.CutPrefix(err.Error(), "json: unknown field "); ok {
		return invalidBody("/"+strings.Trim(name, `"`), "the member is not known for this operation; check its "+
			"spelling")
	}
	return invalidBody("", "the body is not valid JSON")
}

// checkMembers walks the tokens of body: every member name has the form of memberName and is there once in its
// object, no value is null, every number fits a float64, and nothing nests deeper than maxDepth. A refused value
// gets the JSON pointer (RFC 6901) of its place.
//
// null is refused because no schema of a POST body allows it, and encoding/json would leave the field unchanged, so
// null and a missing member would look the same. A JSON merge patch (RFC 7396) uses null to remove a member; the
// PATCH routes read it with ReadMergePatchNulls, which passes nulls: a null member at the top is then added to it.
func checkMembers(body []byte, nulls *[]string) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var stack []level
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return invalidBody("", "the body is not valid JSON")
		}
		top := len(stack) - 1
		if top >= 0 && stack[top].object && stack[top].key {
			if tok == json.Delim('}') {
				stack = stack[:top]
			} else if err := stack[top].member(tok); err != nil {
				return err
			}
			continue
		}
		if tok == json.Delim(']') {
			stack = stack[:top]
			continue
		}
		if top >= 0 {
			stack[top].enter()
		}
		if topNull(tok, stack, nulls) {
			continue
		}
		if err := checkValue(tok, pointer(stack)); err != nil {
			return err
		}
		if stack, err = nest(stack, tok); err != nil {
			return err
		}
	}
}

// topNull adds the member of a null at the top of a merge patch to nulls and reports whether it did. nulls is nil
// for a body that takes no null.
func topNull(tok json.Token, stack []level, nulls *[]string) bool {
	if tok != nil || nulls == nil || len(stack) != 1 || !stack[0].object {
		return false
	}
	*nulls = append(*nulls, stack[0].name)
	return true
}

// level is one open object or array of checkMembers.
type level struct {
	object bool
	seen   map[string]bool
	// key is set when the next token of an object is a member name.
	key bool
	// name is the member of an object whose value is read; index is the item of an array that is read.
	name  string
	index int
}

// member checks the member name tok of the object l.
func (l *level) member(tok json.Token) error {
	name, _ := tok.(string)
	if !memberName.MatchString(name) {
		return invalidBody("", "a member name is not one of the schema; names are lower case with _")
	}
	if l.seen[name] {
		return invalidBody("/"+name, "the member is there twice; send it once")
	}
	l.seen[name], l.key, l.name = true, false, name
	return nil
}

// enter moves l to the next value: in an object the value of the member just read, in an array the next item.
func (l *level) enter() {
	if l.object {
		l.key = true
		return
	}
	l.index++
}

// pointer is the JSON pointer of the value that stack reads. Member names have the form of memberName, so none
// needs the escapes of RFC 6901.
func pointer(stack []level) string {
	var b strings.Builder
	for _, l := range stack {
		b.WriteByte('/')
		if l.object {
			b.WriteString(l.name)
		} else {
			b.WriteString(strconv.Itoa(l.index))
		}
	}
	return b.String()
}

// checkValue refuses null and a number that no float64 holds: encoding/json would fail on it without naming the
// member.
func checkValue(tok json.Token, at string) error {
	switch v := tok.(type) {
	case nil:
		return invalidBody(at, "null is not a value of the schema; leave the member out")
	case json.Number:
		if _, err := strconv.ParseFloat(string(v), 64); err != nil {
			return invalidBody(at, "the number is out of range")
		}
	}
	return nil
}

// nest opens a level for the value tok when it starts an object or an array.
func nest(stack []level, tok json.Token) ([]level, error) {
	switch tok {
	case json.Delim('{'), json.Delim('['):
		if len(stack) == maxDepth {
			return nil, invalidBody("", "the body nests too deep")
		}
		obj := tok == json.Delim('{')
		// index starts before the first item; enter moves it to 0.
		return append(stack, level{object: obj, seen: map[string]bool{}, key: obj, index: -1}), nil
	}
	return stack, nil
}

// unpairedSurrogate reports whether body escapes one half of a UTF-16 surrogate pair without the other, such as
// "\ud800". encoding/json puts U+FFFD in its place, so the server would store another text than the client sent.
// A backslash appears only in a string of valid JSON, so the scan needs no state of its own.
func unpairedSurrogate(body []byte) bool {
	for i := 0; i+1 < len(body); i++ {
		if body[i] != '\\' {
			continue
		}
		r, ok := escapedUnit(body[i:])
		switch {
		case !ok:
			// Another escape, such as \" or \\: skip its second byte.
			i++
		case r >= 0xdc00 && r <= 0xdfff:
			return true
		case r >= 0xd800 && r <= 0xdbff:
			low, ok := escapedUnit(body[i+6:])
			if !ok || low < 0xdc00 || low > 0xdfff {
				return true
			}
			i += 11
		default:
			i += 5
		}
	}
	return false
}

// escapedUnit reads the escape \uXXXX at the start of b.
func escapedUnit(b []byte) (rune, bool) {
	if len(b) < 6 || b[0] != '\\' || b[1] != 'u' {
		return 0, false
	}
	v, err := strconv.ParseUint(string(b[2:6]), 16, 16)
	return rune(v), err == nil
}
