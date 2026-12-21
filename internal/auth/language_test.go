// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package auth

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// TestSetLanguage checks the language choice of decision 0067: a person sets their own, the entry has the old and
// the new value, the same value again writes nothing, and the next session carries the choice.
func TestSetLanguage(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	p := f.user(t, "dev", Developer)
	dev := PersonActor(p).From(Origin{Port: UserPort, Address: testAddr})
	for _, step := range []struct {
		choice, old string
		entry       bool
	}{
		{"de", LanguageBrowser, true},
		{"de", "", false},
		{"en", "de", true},
		{LanguageBrowser, "en", true},
	} {
		f.rec.start(0)
		if err := f.m.SetLanguage(f.ctx, dev, step.choice); err != nil {
			t.Fatalf("%s: %v", step.choice, err)
		}
		if !step.entry {
			if len(f.rec.records) != 0 {
				t.Errorf("%s again: %d entries, want none", step.choice, len(f.rec.records))
			}
			continue
		}
		if len(f.rec.records) != 1 {
			t.Fatalf("%s: %d entries, want 1", step.choice, len(f.rec.records))
		}
		r := f.rec.records[0]
		want := fmt.Sprint([]Change{{Key: "language", Old: step.old, New: step.choice}})
		if r.Kind != KindUserLanguage || fmt.Sprint(r.Changes) != want {
			t.Errorf("%s: entry %s %v, want %s %s", step.choice, r.Kind, r.Changes, KindUserLanguage, want)
		}
	}
	if err := f.m.SetLanguage(f.ctx, dev, "de"); err != nil {
		t.Fatal(err)
	}
	got, err := f.login(UserPort, "dev", strongPassword)
	if err != nil || got.Language != "de" {
		t.Errorf("the person after the login: language %q, %v; want de", got.Language, err)
	}
}

func TestSetLanguageRefused(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dev := PersonActor(f.user(t, "dev", Developer))
	for _, c := range []struct {
		name   string
		by     Actor
		choice string
		want   error
	}{
		{"operator", f.root, "de", ErrForbidden},
		{"empty", dev, "", ErrInvalid},
		{"region", dev, "de-AT", ErrInvalid},
		{"upper case", dev, "DE", ErrInvalid},
		{"too long", dev, "abcdefghi", ErrInvalid},
	} {
		if err := f.m.SetLanguage(f.ctx, c.by, c.choice); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	if err := f.m.SetLanguage(f.ctx, dev, "fr"); err == nil || !strings.Contains(err.Error(), "FOREIGN KEY") {
		t.Errorf("a tag the table does not hold: %v", err)
	}
	if err := f.m.SetLanguage(f.ctx, PersonActor(Person{ID: 99, Name: "x"}), "de"); err == nil {
		t.Error("an unknown user passed")
	}
	f.rec.start(1)
	if err := f.m.SetLanguage(f.ctx, dev, "de"); !errors.Is(err, errRecord) {
		t.Errorf("an audit log that cannot be written: %v", err)
	}
	if u, err := f.st.User(f.ctx, 1); err != nil || u.Language != "" {
		t.Errorf("after a failed entry: language %q, %v; want unchanged", u.Language, err)
	}
}
