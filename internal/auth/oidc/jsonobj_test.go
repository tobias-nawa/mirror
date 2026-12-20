// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oidc

import (
	"strings"
	"testing"
)

// TestParseObjectRefuses checks that a provider answer that is not exactly one JSON object is refused.
func TestParseObjectRefuses(t *testing.T) {
	for _, c := range []struct{ data, want string }{
		{`{"a":}`, "not valid JSON"},
		{`{"a":1`, "not valid JSON"},
		{`{"a":1,}`, "not valid JSON"},
		{`{1:2}`, "not valid JSON"},
		{`{"a":1}{}`, "data after the JSON object"},
		{`["a"]`, "not a JSON object"},
	} {
		if _, err := parseObject([]byte(c.data)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("parseObject(%s) = %v, want %q", c.data, err, c.want)
		}
	}
}

// TestObjectMembersRefuse checks that a member of the wrong type is refused, never read as missing or as zero.
func TestObjectMembersRefuse(t *testing.T) {
	obj, err := parseObject([]byte(`{"n": 1e400, "s": 7, "l": "x", "b": "yes", "e": ["a", 1]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := obj.numericDate("n"); !ok || err == nil || !strings.Contains(err.Error(), "not a number") {
		t.Errorf("numericDate of 1e400: %v, %v", ok, err)
	}
	if _, ok, err := obj.str("s"); !ok || err == nil {
		t.Errorf("str of a number: %v, %v", ok, err)
	}
	if _, ok, err := obj.strList("l"); !ok || err == nil {
		t.Errorf("strList of a string: %v, %v", ok, err)
	}
	if _, ok, err := obj.strList("e"); !ok || err == nil {
		t.Errorf("strList with a number: %v, %v", ok, err)
	}
	if _, err := obj.boolean("b"); err == nil {
		t.Errorf("boolean of a string: %v", err)
	}
}
