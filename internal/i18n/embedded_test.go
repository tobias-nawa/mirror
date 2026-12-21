// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package i18n

import (
	"slices"
	"testing"
)

// TestLoadEmbedded checks that the files inside the binary load and that every key has its German text.
func TestLoadEmbedded(t *testing.T) {
	rec := &recorder{}
	c, err := LoadEmbedded(rec.report)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Keys()) == 0 {
		t.Fatal("the embedded files hold no key")
	}
	for _, tag := range Tags() {
		if missing := c.Missing(tag); len(missing) > 0 {
			t.Errorf("%s: no translation for %v", tag, missing)
		}
	}
	if got := c.T(German, "login.title", nil); got != "Anmelden" {
		t.Errorf("login.title in German = %q", got)
	}
	if len(rec.errs) > 0 {
		t.Errorf("lookup errors: %v", rec.errs)
	}
}

func TestTags(t *testing.T) {
	if got := Tags(); !slices.Equal(got, []Tag{English, German}) {
		t.Errorf("Tags() = %v", got)
	}
}

func TestTextIn(t *testing.T) {
	c, err := LoadEmbedded(func(err error) { t.Error(err) })
	if err != nil {
		t.Fatal(err)
	}
	de := c.In(German)
	if de.Lang() != "de" || de.T("common.nav.users", nil) != "Benutzer" {
		t.Errorf("German: %q %q", de.Lang(), de.T("common.nav.users", nil))
	}
	if de.Name() != "Deutsch" || c.In(English).Name() != "English" || Tag(99).Name() != "English" {
		t.Errorf("own names: %q %q %q", de.Name(), c.In(English).Name(), Tag(99).Name())
	}
}

func TestChoose(t *testing.T) {
	tests := []struct {
		stored, header string
		want           Tag
		fromHeader     bool
	}{
		{"", "de-DE,de;q=0.9", German, true},
		{"browser", "de", German, true},
		{"en", "de", English, false},
		{"de", "en", German, false},
		{"de-AT", "en", English, true},
		{"DE", "en", English, true},
		{"fr", "", English, true},
	}
	for _, tt := range tests {
		got, fromHeader := Choose(tt.stored, tt.header)
		if got != tt.want || fromHeader != tt.fromHeader {
			t.Errorf("Choose(%q, %q) = %v %v, want %v %v", tt.stored, tt.header, got, fromHeader, tt.want,
				tt.fromHeader)
		}
	}
}
