// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package policy

import (
	"errors"
	"testing"

	"github.com/tobias-nawa/mirror/internal/version"
)

func TestNormalizeEntry(t *testing.T) {
	norm, key := NormalizePyPI, VersionKey(version.PEP440Key)
	for _, c := range []struct {
		name  string
		e     Entry
		deny  bool
		want  Entry
		field string
	}{
		{"deny a version", Entry{Package: "Requests", Version: "v1.0", Reason: "r"}, true,
			Entry{Package: "requests", Version: "1", Reason: "r"}, ""},
		{"allow a package", Entry{Package: "Foo_Bar", Reason: "r"}, false, Entry{Package: "foo-bar", Reason: "r"}, ""},
		{"deny a prefix", Entry{Package: "Evil_*", Reason: "r"}, true, Entry{Package: "evil-*", Reason: "r"}, ""},
		{"no reason", Entry{Package: "a", Reason: " "}, true, Entry{}, "reason"},
		{"no name", Entry{Reason: "r"}, true, Entry{}, "package"},
		{"prefix in an allow entry", Entry{Package: "a*", Reason: "r"}, false, Entry{}, "package"},
		{"star inside", Entry{Package: "a*b", Reason: "r"}, true, Entry{}, "package"},
		{"prefix with a version", Entry{Package: "a*", Version: "1", Reason: "r"}, true, Entry{}, "version"},
		{"name the type refuses", Entry{Package: "a b", Reason: "r"}, true, Entry{}, "package"},
		{"name with another character", Entry{Package: "a/b", Reason: "r"}, true, Entry{}, "package"},
		{"version range", Entry{Package: "a", Version: "1.*", Reason: "r"}, true, Entry{}, "version"},
		{"version the type cannot read", Entry{Package: "a", Version: "one", Reason: "r"}, false, Entry{}, "version"},
	} {
		got, err := NormalizeEntry(norm, key, key, c.e, c.deny)
		var ee *EntryError
		switch {
		case c.field == "" && (err != nil || got != c.want):
			t.Errorf("%s: %+v, %v", c.name, got, err)
		case c.field != "" && (!errors.As(err, &ee) || ee.Field != c.field || ee.Error() == ""):
			t.Errorf("%s: %v, want an error of %s", c.name, err, c.field)
		}
	}
	if _, err := NormalizeEntry(nil, key, key, Entry{Package: "a", Reason: "r"}, true); !errors.Is(err, errNoRules) {
		t.Errorf("without rules: %v", err)
	}
}

// TestWithEntries: the entries of the database block and lift like those of the config file, a copy holds them and
// the policy it came from does not, and one entry that does not fit fails the whole policy.
func TestWithEntries(t *testing.T) {
	l, in := baseCase()
	p, err := Merge(l)
	if err != nil {
		t.Fatal(err)
	}
	denied, err := p.WithEntries([]Entry{{Package: "next", Version: "16.5.2", Reason: "incident"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	allowed, err := p.WithEntries(nil, []Entry{{Package: "next", Version: "16.5.2", Reason: "urgent fix"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		p    *Policy
		want Code
	}{{"neither", p, CodeCooldownActive}, {"deny", denied, CodeDenyList}, {"allow", allowed, CodeAllowList}} {
		in.Policy = c.p
		if d := Decide(in); d.Code != c.want {
			t.Errorf("%s: %+v, want %s", c.name, d, c.want)
		}
	}
	both, err := allowed.WithEntries([]Entry{{Package: "next", Reason: "every version"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	in.Policy = both
	if d := Decide(in); d.Code != CodeDenyList {
		t.Errorf("a deny entry and an allow entry: %+v", d)
	}
	_, err = p.WithEntries([]Entry{{Package: "a", Reason: "r"}}, []Entry{{Package: "b", Reason: "r"},
		{Package: "next*", Reason: "r"}})
	var at *EntryAtError
	var ee *EntryError
	if !errors.As(err, &at) || at.Deny || at.Index != 1 || !errors.As(err, &ee) || at.Error() != ee.Error() {
		t.Errorf("an allow entry for a prefix: %v", err)
	}
	if _, err := (*Policy)(nil).WithEntries(nil, nil); err == nil {
		t.Error("a nil policy took entries")
	}
}

// TestEntryIndex: a prefix and a name both find their entries, a copy with more entries leaves the index it came
// from as it was, and a name without entries finds none.
func TestEntryIndex(t *testing.T) {
	base := entryIndex{}.with([]Entry{{Package: "a"}, {Package: "evil-*"}})
	more := base.with([]Entry{{Package: "a", Version: "1"}, {Package: "b"}, {Package: "x*"}})
	count := func(x entryIndex, pkg string) int {
		n := 0
		x.any(pkg, func(e Entry) bool {
			if matchName(e.Package, pkg) {
				n++
			}
			return false
		})
		return n
	}
	for _, c := range []struct {
		x    entryIndex
		pkg  string
		want int
	}{{base, "a", 1}, {more, "a", 2}, {base, "b", 0}, {more, "b", 1}, {base, "evil-pkg", 1}, {base, "xy", 0},
		{more, "xy", 1}, {more, "c", 0}} {
		if got := count(c.x, c.pkg); got != c.want {
			t.Errorf("%s: %d entries, want %d", c.pkg, got, c.want)
		}
	}
}
