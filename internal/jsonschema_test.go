// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"encoding/json"
	"fmt"
	"math/big"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

// This file is the validator of decision 0066: the JSON Schema keywords that api/openapi.yaml uses, on the standard
// library, for tests only. A keyword it does not know fails the validation, so the schema cannot use one that is not
// checked.

// schemaKeywords are the keywords the validator checks; schemaAnnotations carry no check.
var (
	schemaKeywords = []string{"type", "enum", "const", "pattern", "minimum", "maximum", "minLength", "maxLength",
		"minItems", "maxItems", "minProperties", "maxProperties", "required", "properties", "additionalProperties",
		"items", "oneOf", "propertyNames", "$ref"}
	schemaAnnotations = []string{"description", "examples", "default", "format", "writeOnly", "contentMediaType"}
)

// validator checks JSON values against the schemas of one OpenAPI document. Tests that run in parallel share it, so
// mu guards the compiled patterns.
type validator struct {
	doc     map[string]any
	mu      sync.Mutex
	regexps map[string]*regexp.Regexp
}

func newValidator(doc map[string]any) *validator {
	return &validator{doc: doc, regexps: map[string]*regexp.Regexp{}}
}

// validateJSON decodes body with numbers kept exact and checks it against schema.
func (v *validator) validateJSON(body []byte, schema any) error {
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return fmt.Errorf("the body is not JSON: %w", err)
	}
	if dec.More() {
		return fmt.Errorf("the body holds more than one JSON value")
	}
	return v.validate("", val, schema)
}

// resolve follows a $ref of the form #/a/b/c within the document.
func (v *validator) resolve(ref string) (any, error) {
	rest, ok := strings.CutPrefix(ref, "#/")
	if !ok {
		return nil, fmt.Errorf("the reference %q does not point into the document", ref)
	}
	var cur any = v.doc
	for _, part := range strings.Split(rest, "/") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("the reference %q does not resolve", ref)
		}
		if cur, ok = m[part]; !ok {
			return nil, fmt.Errorf("the reference %q does not resolve", ref)
		}
	}
	return cur, nil
}

func (v *validator) validate(at string, val, schema any) error {
	s, ok := schema.(map[string]any)
	if !ok {
		return fmt.Errorf("%s: the schema is not a map", at)
	}
	for k := range s {
		if !slices.Contains(schemaKeywords, k) && !slices.Contains(schemaAnnotations, k) &&
			!strings.HasPrefix(k, "x-mirror-") {
			return fmt.Errorf("%s: the schema keyword %q is not known to the validator", at, k)
		}
	}
	if ref, ok := s["$ref"].(string); ok {
		target, err := v.resolve(ref)
		if err != nil {
			return err
		}
		if err := v.validate(at, val, target); err != nil {
			return err
		}
	}
	for _, check := range []func(string, any, map[string]any) error{v.checkType, v.checkEnum, v.checkString,
		v.checkNumber, v.checkArray, v.checkObject, v.checkOneOf} {
		if err := check(at, val, s); err != nil {
			return err
		}
	}
	return nil
}

// jsonType names the JSON type of val; a number without a fraction is an integer, as JSON Schema counts it.
func jsonType(val any) string {
	switch x := val.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case string:
		return "string"
	case json.Number:
		if r, ok := new(big.Rat).SetString(x.String()); ok && r.IsInt() {
			return "integer"
		}
		return "number"
	case int64:
		return "integer"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	}
	return fmt.Sprintf("%T", val)
}

func (v *validator) checkType(at string, val any, s map[string]any) error {
	t, ok := s["type"]
	if !ok {
		return nil
	}
	var types []string
	switch x := t.(type) {
	case string:
		types = []string{x}
	case []any:
		for _, e := range x {
			types = append(types, fmt.Sprint(e))
		}
	}
	got := jsonType(val)
	if slices.Contains(types, got) || (got == "integer" && slices.Contains(types, "number")) {
		return nil
	}
	return fmt.Errorf("%s: %s, want %v", at, got, types)
}

func (v *validator) checkEnum(at string, val any, s map[string]any) error {
	if c, ok := s["const"]; ok && !sameJSON(val, c) {
		return fmt.Errorf("%s: %v, want the constant %v", at, val, c)
	}
	list, ok := s["enum"].([]any)
	if !ok {
		return nil
	}
	for _, e := range list {
		if sameJSON(val, e) {
			return nil
		}
	}
	return fmt.Errorf("%s: %v is not in the enum %v", at, val, list)
}

// sameJSON compares a decoded JSON value with a value of the schema.
func sameJSON(a, b any) bool {
	if n, ok := a.(json.Number); ok {
		return n.String() == fmt.Sprint(b)
	}
	return a == b
}

func (v *validator) checkString(at string, val any, s map[string]any) error {
	str, ok := val.(string)
	if !ok {
		return nil
	}
	n := int64(utf8.RuneCountInString(str))
	if lo, ok := s["minLength"].(int64); ok && n < lo {
		return fmt.Errorf("%s: %d characters, want at least %d", at, n, lo)
	}
	if hi, ok := s["maxLength"].(int64); ok && n > hi {
		return fmt.Errorf("%s: %d characters, want at most %d", at, n, hi)
	}
	if p, ok := s["pattern"].(string); ok {
		re, err := v.regexp(p)
		if err != nil {
			return err
		}
		if !re.MatchString(str) {
			return fmt.Errorf("%s: %q does not match %s", at, str, p)
		}
	}
	return nil
}

func (v *validator) regexp(p string) (*regexp.Regexp, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if re, ok := v.regexps[p]; ok {
		return re, nil
	}
	re, err := regexp.Compile(p)
	if err != nil {
		return nil, fmt.Errorf("the pattern %q does not compile: %w", p, err)
	}
	v.regexps[p] = re
	return re, nil
}

func (v *validator) checkNumber(at string, val any, s map[string]any) error {
	n, ok := val.(json.Number)
	if !ok {
		return nil
	}
	r, ok := new(big.Rat).SetString(n.String())
	if !ok {
		return fmt.Errorf("%s: %s is not a number", at, n)
	}
	if lo, ok := s["minimum"].(int64); ok && r.Cmp(big.NewRat(lo, 1)) < 0 {
		return fmt.Errorf("%s: %s is below the minimum %d", at, n, lo)
	}
	if hi, ok := s["maximum"].(int64); ok && r.Cmp(big.NewRat(hi, 1)) > 0 {
		return fmt.Errorf("%s: %s is above the maximum %d", at, n, hi)
	}
	return nil
}

func (v *validator) checkArray(at string, val any, s map[string]any) error {
	list, ok := val.([]any)
	if !ok {
		return nil
	}
	if lo, ok := s["minItems"].(int64); ok && int64(len(list)) < lo {
		return fmt.Errorf("%s: %d items, want at least %d", at, len(list), lo)
	}
	if hi, ok := s["maxItems"].(int64); ok && int64(len(list)) > hi {
		return fmt.Errorf("%s: %d items, want at most %d", at, len(list), hi)
	}
	if items, ok := s["items"]; ok {
		for i, e := range list {
			if err := v.validate(fmt.Sprintf("%s/%d", at, i), e, items); err != nil {
				return err
			}
		}
	}
	return nil
}

func (v *validator) checkObject(at string, val any, s map[string]any) error {
	obj, ok := val.(map[string]any)
	if !ok {
		return nil
	}
	if lo, ok := s["minProperties"].(int64); ok && int64(len(obj)) < lo {
		return fmt.Errorf("%s: %d members, want at least %d", at, len(obj), lo)
	}
	if hi, ok := s["maxProperties"].(int64); ok && int64(len(obj)) > hi {
		return fmt.Errorf("%s: %d members, want at most %d", at, len(obj), hi)
	}
	if req, ok := s["required"].([]any); ok {
		for _, r := range req {
			if _, ok := obj[fmt.Sprint(r)]; !ok {
				return fmt.Errorf("%s: the required member %v is missing", at, r)
			}
		}
	}
	for k, e := range obj {
		if err := v.checkMember(at, k, e, s); err != nil {
			return err
		}
	}
	return nil
}

// checkMember checks one member of an object: its name, and its value against properties or additionalProperties.
func (v *validator) checkMember(at, k string, e any, s map[string]any) error {
	if names, ok := s["propertyNames"]; ok {
		if err := v.validate(at+"/"+k+" (name)", k, names); err != nil {
			return err
		}
	}
	props, _ := s["properties"].(map[string]any)
	if ps, ok := props[k]; ok {
		return v.validate(at+"/"+k, e, ps)
	}
	switch add := s["additionalProperties"].(type) {
	case bool:
		if !add {
			return fmt.Errorf("%s: the member %q is not in the schema", at, k)
		}
	case map[string]any:
		return v.validate(at+"/"+k, e, add)
	}
	return nil
}

func (v *validator) checkOneOf(at string, val any, s map[string]any) error {
	list, ok := s["oneOf"].([]any)
	if !ok {
		return nil
	}
	matched := 0
	for _, sub := range list {
		if v.validate(at, val, sub) == nil {
			matched++
		}
	}
	if matched != 1 {
		return fmt.Errorf("%s: the value matches %d schemas of oneOf, want 1", at, matched)
	}
	return nil
}
