// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package apihttp

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type sample struct {
	Name  string   `json:"name"`
	Count int      `json:"count"`
	Inner *sample  `json:"inner"`
	List  []sample `json:"list"`
}

func jsonRequest(body, contentType string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	return r
}

func TestReadJSON(t *testing.T) {
	deep := strings.Repeat(`{"inner":`, maxDepth) + `{}` + strings.Repeat(`}`, maxDepth)
	for _, c := range []struct {
		name, body, contentType string
		code, pointer           string
	}{
		{"object", `{"name":"a","count":2,"inner":{"name":"b"},"list":[{"count":1}]}`, "application/json", "", ""},
		{"charset", `{}`, "application/json; charset=UTF-8", "", ""},
		{"space around", " \n{} \n", "application/json", "", ""},
		{"no type", `{}`, "", CodeUnsupportedMediaType, ""},
		{"other type", `{}`, "text/plain", CodeUnsupportedMediaType, ""},
		{"merge patch", `{}`, "application/merge-patch+json", CodeUnsupportedMediaType, ""},
		{"other charset", `{}`, "application/json; charset=latin1", CodeUnsupportedMediaType, ""},
		{"other parameter", `{}`, "application/json; x=1", CodeUnsupportedMediaType, ""},
		{"bad type", `{}`, "application/", CodeUnsupportedMediaType, ""},
		{"empty", ``, "application/json", CodeInvalidRequest, ""},
		{"not UTF-8", "{\"name\":\"\xff\"}", "application/json", CodeInvalidRequest, ""},
		{"not JSON", `{"name":`, "application/json", CodeInvalidRequest, ""},
		{"bad token", `{"name":}`, "application/json", CodeInvalidRequest, ""},
		{"unknown member", `{"other":1}`, "application/json", CodeInvalidRequest, "/other"},
		{"nested unknown member", `{"inner":{"other":1}}`, "application/json", CodeInvalidRequest, "/other"},
		{"member twice", `{"name":"a","name":"b"}`, "application/json", CodeInvalidRequest, "/name"},
		{"member twice nested", `{"list":[{"count":1,"count":2}]}`, "application/json", CodeInvalidRequest, "/count"},
		{"same member in two objects", `{"name":"a","inner":{"name":"b"}}`, "application/json", "", ""},
		{"other case", `{"Name":"a"}`, "application/json", CodeInvalidRequest, ""},
		{"other type of value", `{"count":"2"}`, "application/json", CodeInvalidRequest, "/count"},
		{"nested other type", `{"inner":{"count":true}}`, "application/json", CodeInvalidRequest, "/inner/count"},
		{"not an object", `[1]`, "application/json", CodeInvalidRequest, ""},
		{"null", `null`, "application/json", CodeInvalidRequest, ""},
		{"array member of another type", `{"list":{}}`, "application/json", CodeInvalidRequest, "/list"},
		{"two values", `{} {}`, "application/json", CodeInvalidRequest, ""},
		{"too deep", deep, "application/json", CodeInvalidRequest, ""},
		{"null member", `{"name":null}`, "application/json", CodeInvalidRequest, "/name"},
		{"null item", `{"list":[{},null]}`, "application/json", CodeInvalidRequest, "/list/1"},
		{"null nested", `{"list":[{"inner":{"name":null}}]}`, "application/json", CodeInvalidRequest,
			"/list/0/inner/name"},
		{"number out of range", `{"count":1e400}`, "application/json", CodeInvalidRequest, "/count"},
		{"number out of range in an item", `{"list":[{},{"count":-1e400}]}`, "application/json",
			CodeInvalidRequest, "/list/1/count"},
		{"surrogate pair", `{"name":"\ud83d\ude00"}`, "application/json", "", ""},
		{"escaped backslash before u", `{"name":"\\ud800"}`, "application/json", "", ""},
		{"other escapes", `{"name":"\"\n\u00e9"}`, "application/json", "", ""},
		{"high surrogate alone", `{"name":"\ud800"}`, "application/json", CodeInvalidRequest, ""},
		{"high surrogate at the end", `{"name":"a\ud800"}`, "application/json", CodeInvalidRequest, ""},
		{"high surrogate and a letter", `{"name":"\ud800\u0041"}`, "application/json", CodeInvalidRequest, ""},
		{"low surrogate alone", `{"name":"\udc00"}`, "application/json", CodeInvalidRequest, ""},
		{"two high surrogates", `{"name":"\ud800\ud800"}`, "application/json", CodeInvalidRequest, ""},
		{"too large", `{"name":"` + strings.Repeat("a", MaxBody) + `"}`, "application/json", CodeRequestTooLarge, ""},
	} {
		var dst sample
		err := ReadJSON(jsonRequest(c.body, c.contentType), &dst)
		if c.code == "" {
			if err != nil {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		var be *BodyError
		if !errors.As(err, &be) || be.Code != c.code || be.Pointer != c.pointer {
			t.Errorf("%s: %v, want %s at %q", c.name, err, c.code, c.pointer)
			continue
		}
		if strings.Contains(be.Detail, "Name") || strings.Contains(be.Detail, "latin1") {
			t.Errorf("%s: the detail quotes the client: %s", c.name, be.Detail)
		}
	}
}

// TestReadJSONServerLimit: a body that the server cut with http.MaxBytesReader is too large as well.
func TestReadJSONServerLimit(t *testing.T) {
	r := jsonRequest(`{"name":"abcdef"}`, "application/json")
	r.Body = http.MaxBytesReader(httptest.NewRecorder(), r.Body, 4)
	var be *BodyError
	if err := ReadJSON(r, &sample{}); !errors.As(err, &be) || be.Code != CodeRequestTooLarge {
		t.Errorf("%v", err)
	}
	r = jsonRequest(`{}`, "application/json")
	r.Body = errReader{}
	if err := ReadJSON(r, &sample{}); !errors.As(err, &be) || be.Code != CodeInvalidRequest || be.Error() == "" {
		t.Errorf("a body that cannot be read: %v", err)
	}
}

// TestReadMergePatch: a merge patch has its own type, and a body of application/json is refused.
func TestReadMergePatch(t *testing.T) {
	var dst sample
	if err := ReadMergePatch(jsonRequest(`{"name":"a"}`, "application/merge-patch+json; charset=utf-8"),
		&dst); err != nil || dst.Name != "a" {
		t.Errorf("%v %+v", err, dst)
	}
	var be *BodyError
	if err := ReadMergePatch(jsonRequest(`{}`, "application/json"), &dst); !errors.As(err, &be) ||
		be.Code != CodeUnsupportedMediaType || !strings.Contains(be.Detail, "merge-patch") {
		t.Errorf("%v", err)
	}
}

// TestReadMergePatchRaw: a patch whose member names are key paths passes, after the checks of the type, the size,
// and the text.
func TestReadMergePatchRaw(t *testing.T) {
	const patch = "application/merge-patch+json"
	body, err := ReadMergePatchRaw(jsonRequest(`{"mirrors.a.policy.cooldown":"7d"}`, patch))
	if err != nil || string(body) != `{"mirrors.a.policy.cooldown":"7d"}` {
		t.Errorf("%s, %v", body, err)
	}
	for _, c := range []struct {
		body, contentType, code string
	}{
		{`{}`, "application/json", CodeUnsupportedMediaType},
		{`[]`, patch, CodeInvalidRequest},
		{"{\"a\":\"\xff\"}", patch, CodeInvalidRequest},
		{`{"a":"\ud800"}`, patch, CodeInvalidRequest},
		{`{"a":"` + strings.Repeat("a", MaxBody) + `"}`, patch, CodeRequestTooLarge},
	} {
		var be *BodyError
		if _, err := ReadMergePatchRaw(jsonRequest(c.body, c.contentType)); !errors.As(err, &be) || be.Code != c.code {
			t.Errorf("%.30q: %v, want %s", c.body, err, c.code)
		}
	}
}

func TestBodyTime(t *testing.T) {
	for _, c := range []struct {
		in, want string
		ok       bool
	}{
		{"", "0001-01-01T00:00:00Z", true},
		{"2026-12-22T10:00:00Z", "2026-12-22T10:00:00Z", true},
		{"2026-12-22T10:00:00.5Z", "2026-12-22T10:00:00.5Z", true},
		{"2026-12-22T10:00:00+01:00", "", false},
		{"2026-12-22", "", false},
		{"soon", "", false},
	} {
		got, err := BodyTime("/expires", c.in)
		var be *BodyError
		if c.ok != (err == nil) || c.ok && got.Format(time.RFC3339Nano) != c.want ||
			!c.ok && (!errors.As(err, &be) || be.Pointer != "/expires") {
			t.Errorf("%q: %v %v", c.in, got, err)
		}
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("reset") }
func (errReader) Close() error             { return nil }

// FuzzReadJSON decodes any body without a panic. A body it accepts is one JSON object of the schema of sample:
// encoding/json decodes it the same way, and no member name is there twice in an object.
func FuzzReadJSON(f *testing.F) {
	for _, s := range []string{`{"name":"a","count":1}`, `{"inner":{"list":[{}]}}`, `{"name":"a","name":"b"}`,
		`{"Name":"a"}`, `[]`, `{} {}`, "{\"name\":\"\xff\"}", `{"count":1e400}`, `{"name":null}`,
		`{"name":"\ud800"}`, `{"name":"\ud83d\ude00"}`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, body string) {
		var got sample
		if err := decodeJSON([]byte(body), &got, nil); err != nil {
			var be *BodyError
			if !errors.As(err, &be) || be.Code != CodeInvalidRequest {
				t.Fatalf("%q: %v", body, err)
			}
			return
		}
		var std sample
		if err := json.Unmarshal([]byte(body), &std); err != nil {
			t.Fatalf("%q is accepted, but encoding/json refuses it: %v", body, err)
		}
		a, _ := json.Marshal(got)
		b, _ := json.Marshal(std)
		if string(a) != string(b) {
			t.Errorf("%q decodes to %s, encoding/json to %s", body, a, b)
		}
		if err := checkMembers([]byte(body), nil); err != nil {
			t.Errorf("%q passed with %v", body, err)
		}
	})
}

// TestReadMergePatchNulls: a null member at the top of a merge patch is named and changes nothing in dst; a null
// below the top, an unknown member that is null, and every check of ReadJSON still refuse the body.
func TestReadMergePatchNulls(t *testing.T) {
	const patch = "application/merge-patch+json"
	cases := []struct {
		body, nulls, pointer string
		ok                   bool
	}{
		{body: `{"name":null,"count":2}`, nulls: "name", ok: true},
		{body: `{"inner":null,"list":null}`, nulls: "inner list", ok: true},
		{body: `{"name":"a"}`, ok: true},
		{body: `{"inner":{"name":null}}`, pointer: "/inner/name"},
		{body: `{"list":[null]}`, pointer: "/list/0"},
		{body: `{"zz":null}`, pointer: "/zz"},
		{body: `{"name":null,"name":null}`, pointer: "/name"},
		{body: `null`},
	}
	for _, c := range cases {
		dst := sample{Name: "kept", Inner: &sample{}}
		nulls, err := ReadMergePatchNulls(jsonRequest(c.body, patch), &dst)
		if c.ok {
			if err != nil || strings.Join(nulls, " ") != c.nulls {
				t.Errorf("%s: %q, %v", c.body, nulls, err)
			}
			if strings.Contains(c.nulls, "name") && dst.Name != "kept" {
				t.Errorf("%s: a null member changed the field to %q", c.body, dst.Name)
			}
			continue
		}
		var be *BodyError
		if !errors.As(err, &be) || be.Code != CodeInvalidRequest || be.Pointer != c.pointer {
			t.Errorf("%s: %v, want invalid-request at %q", c.body, err, c.pointer)
		}
	}
	var be *BodyError
	if _, err := ReadMergePatchNulls(jsonRequest(`{}`, "application/json"), &sample{}); !errors.As(err, &be) ||
		be.Code != CodeUnsupportedMediaType {
		t.Errorf("a body of application/json: %v", err)
	}
}

// FuzzReadMergePatchNulls decodes any merge patch without a panic. A body it accepts is one JSON object that
// encoding/json decodes the same way, and each name it returns is a member of the top whose value is null.
func FuzzReadMergePatchNulls(f *testing.F) {
	for _, s := range []string{`{"name":null}`, `{"inner":{"name":null}}`, `{"list":[null]}`, `{"zz":null}`,
		`{"name":null,"name":"a"}`, `{"count":null,"inner":null}`, `[null]`, `{"name":"\ud800"}`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, body string) {
		var got sample
		nulls := []string{}
		if err := decodeJSON([]byte(body), &got, &nulls); err != nil {
			var be *BodyError
			if !errors.As(err, &be) || be.Code != CodeInvalidRequest {
				t.Fatalf("%q: %v", body, err)
			}
			return
		}
		var std sample
		if err := json.Unmarshal([]byte(body), &std); err != nil {
			t.Fatalf("%q is accepted, but encoding/json refuses it: %v", body, err)
		}
		var top map[string]json.RawMessage
		if err := json.Unmarshal([]byte(body), &top); err != nil {
			t.Fatalf("%q is accepted and is no object: %v", body, err)
		}
		for _, name := range nulls {
			if string(top[name]) != "null" {
				t.Errorf("%q: %s is named null, but its value is %s", body, name, top[name])
			}
		}
	})
}
