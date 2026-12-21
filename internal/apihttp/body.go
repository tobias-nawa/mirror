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
	"strings"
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
	if err := checkMediaType(r.Header.Values("Content-Type")); err != nil {
		return err
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge) || len(body) > MaxBody:
		return &BodyError{Code: CodeRequestTooLarge, Detail: "the body is larger than 1 MiB; send less"}
	case err != nil:
		return invalidBody("", "the body cannot be read; send it again")
	}
	return decodeJSON(body, dst)
}

// checkMediaType allows one Content-Type, application/json, with no parameter but charset=utf-8.
func checkMediaType(values []string) error {
	refused := &BodyError{Code: CodeUnsupportedMediaType,
		Detail: "the body must have the type application/json in UTF-8; set Content-Type: application/json"}
	if len(values) != 1 {
		return refused
	}
	typ, params, err := mime.ParseMediaType(values[0])
	if err != nil || typ != "application/json" {
		return refused
	}
	for k, v := range params {
		if k != "charset" || !strings.EqualFold(v, "utf-8") {
			return refused
		}
	}
	return nil
}

// decodeJSON checks the form of body and then decodes it into dst.
func decodeJSON(body []byte, dst any) error {
	// Every request body of the schema is an object; null would decode into nothing and change nothing.
	if trimmed := bytes.TrimSpace(body); len(trimmed) == 0 || trimmed[0] != '{' {
		return invalidBody("", "the request needs a JSON object as its body")
	}
	// encoding/json puts U+FFFD in place of a byte that is not UTF-8; the API refuses such a body instead.
	if !utf8.Valid(body) {
		return invalidBody("", "the body is not UTF-8")
	}
	if err := checkMembers(body); err != nil {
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
// object, and nothing nests deeper than maxDepth.
func checkMembers(body []byte) error {
	dec := json.NewDecoder(bytes.NewReader(body))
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
			if d, ok := tok.(json.Delim); ok && d == '}' {
				stack = stack[:top]
			} else if err := stack[top].member(tok); err != nil {
				return err
			}
			continue
		}
		if top >= 0 && stack[top].object {
			stack[top].key = true
		}
		if stack, err = nest(stack, tok); err != nil {
			return err
		}
	}
}

// level is one open object or array of checkMembers.
type level struct {
	object bool
	seen   map[string]bool
	// key is set when the next token of an object is a member name.
	key bool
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
	l.seen[name], l.key = true, false
	return nil
}

// nest opens or closes a level for the value tok.
func nest(stack []level, tok json.Token) ([]level, error) {
	switch tok {
	case json.Delim('{'), json.Delim('['):
		if len(stack) == maxDepth {
			return nil, invalidBody("", "the body nests too deep")
		}
		obj := tok == json.Delim('{')
		return append(stack, level{object: obj, seen: map[string]bool{}, key: obj}), nil
	case json.Delim(']'):
		return stack[:len(stack)-1], nil
	}
	return stack, nil
}
