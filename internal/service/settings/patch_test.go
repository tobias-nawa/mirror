// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package settings

import (
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/service"
)

func TestDecodePatch(t *testing.T) {
	got, err := DecodePatch([]byte(`{"b":"x","a":true,"c":12,"d":["p","q"],"e":null,"f":[]}`))
	want := []Member{{"a", true}, {"b", "x"}, {"c", int64(12)}, {"d", []string{"p", "q"}}, {"e", nil},
		{"f", []string{}}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%#v, %v", got, err)
	}
	many := make([]string, 0, 201)
	for i := range 201 {
		many = append(many, `"k`+strconv.Itoa(i)+`":1`)
	}
	long := make([]string, 1001)
	for i := range long {
		long[i] = `"x"`
	}
	for _, body := range []string{
		``, `[]`, `{}`, `{"a":1,"a":2}`, `{"":1}`, `{"` + strings.Repeat("k", 401) + `":1}`,
		`{` + strings.Join(many, ",") + `}`, `{"a":1.5}`, `{"a":-1e3}`, `{"a":{"b":1}}`, `{"a":[1]}`,
		`{"a":[` + strings.Join(long, ",") + `]}`, `{"a":1}{}`, `{"a":1`, `{"a":`, `{"a":["x"`, `{"a":[}`, `{1:1}`,
		`{"a":99999999999999999999}`,
	} {
		_, err := DecodePatch([]byte(body))
		if p := service.AsProblem(err); err == nil || p.Code != service.ProblemInvalidRequest {
			t.Errorf("%.40q: %v", body, err)
		}
	}
}

// FuzzDecodePatch: a merge patch of a client never panics, and what DecodePatch takes is sorted, unique, and of the
// value types of the settings.
func FuzzDecodePatch(f *testing.F) {
	for _, s := range []string{`{"policy.cooldown":"7d"}`, `{"a":null,"b":[]}`, `{"a":1,"a":2}`, `{"a":{"b":1}}`,
		`{"a":[1]}`, `{"a":1e400}`, `{"a\u0000":true}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		members, err := DecodePatch(body)
		if err != nil {
			return
		}
		if len(members) == 0 || len(members) > maxMembers {
			t.Fatalf("%d members", len(members))
		}
		for i, m := range members {
			if i > 0 && members[i-1].Path >= m.Path {
				t.Fatalf("not sorted or twice: %q", m.Path)
			}
			switch m.Value.(type) {
			case nil, bool, string, int64, []string:
			default:
				t.Fatalf("value of type %T", m.Value)
			}
		}
	})
}
