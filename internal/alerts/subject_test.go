// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package alerts

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

// TestStoredSubject checks the field rules: at most 200 bytes, cut at a character boundary with "...", and a field
// that fails the text checks of the audit log left out and named in refused.
func TestStoredSubject(t *testing.T) {
	t.Parallel()
	// The cut falls inside the first two-byte character, which then goes too.
	long := strings.Repeat("a", 196) + strings.Repeat("\u00e9", 3)
	got := Subject{Mirror: "npm-main", Package: long, Version: "1\n0", Token: "mirror_api_0123456789abcdef",
		File: strings.Repeat("f", MaxField)}.stored()
	if got.Package != strings.Repeat("a", 196)+cutMark || !utf8.ValidString(got.Package) {
		t.Errorf("cut: %q", got.Package)
	}
	if got.File != strings.Repeat("f", MaxField) {
		t.Error("a field of exactly 200 bytes was cut")
	}
	if got.Version != "" || got.Token != "" || !reflect.DeepEqual(got.Refused, []string{"version", "token"}) {
		t.Errorf("refused: %+v", got)
	}
	back, err := decode(got.encode())
	if err != nil || !reflect.DeepEqual(back, got) {
		t.Errorf("decode: %+v, %v", back, err)
	}
}

// TestSubjectKey checks that the key covers the full values: two names that differ only after byte 200 are two
// keys, value and limit are not part of it, and a node alert of another node is another key.
func TestSubjectKey(t *testing.T) {
	t.Parallel()
	a := Subject{Package: strings.Repeat("p", 300) + "a"}
	b := Subject{Package: strings.Repeat("p", 300) + "b"}
	if a.key("k", "", false) == b.key("k", "", false) {
		t.Error("names that differ after byte 200 have one key")
	}
	if a.stored().Package != b.stored().Package {
		t.Error("the stored names differ")
	}
	if (Subject{Value: "1"}).key("k", "", false) != (Subject{Value: "2"}).key("k", "", false) {
		t.Error("value is part of the key")
	}
	if a.key("k", "n1", false) == a.key("k", "n2", false) || a.key("k", "", false) == a.key("k", "", true) ||
		a.key("k", "", false) == a.key("j", "", false) {
		t.Error("node, summary, or kind is not part of the key")
	}
	// The length prefix keeps fields apart.
	if (Subject{Mirror: "ab", Type: "c"}).key("k", "", false) == (Subject{Mirror: "a", Type: "bc"}).key("k", "", false) {
		t.Error("two fields ran into each other")
	}
}

// TestDecodeRefuses checks the JSON that decode refuses.
func TestDecodeRefuses(t *testing.T) {
	t.Parallel()
	for _, s := range []string{
		`{"mirror":"` + strings.Repeat("m", MaxField+1) + `"}`,
		`{"hash":"abc"}`,
		`{"refused":["password"]}`,
		`{"mirror":"a"}{}`,
		`[]`,
		`{"package":"a\nb"}`,
		`{"refused":["a","b","c","d","e","f","g","h","i","j","k","l","m"]}`,
		strings.Repeat(" ", maxSubjectJSON+1) + "{}",
	} {
		if _, err := decode([]byte(s)); err == nil {
			t.Errorf("decode accepted %.60q", s)
		}
	}
}

// FuzzDecode checks that decode never panics, and that what it accepts encodes to a subject it accepts again with
// the same fields.
func FuzzDecode(f *testing.F) {
	for _, s := range []string{`{}`, `{"mirror":"npm-main","package":"lodash","version":"4.18.1"}`,
		`{"refused":["token"]}`, `{"setting":"policy.dry_run","port":"admin"}`, `{"package":"a...","value":"5"}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := decode(b)
		if err != nil {
			return
		}
		again, err := decode(s.encode())
		if err != nil || !reflect.DeepEqual(again, s) {
			t.Fatalf("decode(encode(%+v)) = %+v, %v", s, again, err)
		}
		if !bytes.Equal(again.encode(), s.encode()) {
			t.Fatal("the encoding changed")
		}
	})
}

// TestEscapedSubjectFits checks that a subject whose every field is full of characters that JSON escapes to six
// bytes still fits the table, and that a cut value comes back unchanged from a second cut.
func TestEscapedSubjectFits(t *testing.T) {
	t.Parallel()
	s := Subject{}
	for _, f := range s.fields() {
		*f.v = strings.Repeat("<&>", MaxField)
	}
	st := s.stored()
	if st.File == "" || len(st.Refused) != 0 {
		t.Fatalf("stored: %+v", st)
	}
	if b := st.encode(); len(b) > maxSubjectJSON {
		t.Errorf("stored subject has %d bytes", len(b))
	}
	if got, err := decode(st.encode()); err != nil || got.Mirror != st.Mirror {
		t.Errorf("decode: %v", err)
	}
	if c := cut(st.Mirror); c != st.Mirror || escapedLen(c) > maxEscaped {
		t.Errorf("second cut: %q", c)
	}
	f := newFixture(t)
	f.raise(Event{Kind: "blob-damaged", Subject: s})
	if v := f.only(); v.Subject.File != st.File || len(v.Subject.Refused) != 0 {
		t.Errorf("stored: %+v", v.Subject)
	}
}
