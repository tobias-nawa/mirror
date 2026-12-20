// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package fileperm

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestParseDACL(t *testing.T) {
	user := "S-1-5-21-1004336348-1177238915-682003330-1001"
	cases := []struct {
		name, sddl string
		want       []entry
		ok         bool
	}{
		{"protected", "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + user + ")",
			[]entry{{"A", "SY"}, {"A", "BA"}, {"A", user}}, true},
		{"inherited", "D:AI(A;ID;FA;;;SY)(A;OICIID;0x1200a9;;;BU)", []entry{{"A", "SY"}, {"A", "BU"}}, true},
		{"deny", "D:PAI(D;;FA;;;WD)(A;;FA;;;SY)", []entry{{"D", "WD"}, {"A", "SY"}}, true},
		{"object entry", "D:(OA;;FA;bf967aba-0de6-11d0-a285-00aa003049e2;;WD)", []entry{{"OA", "WD"}}, true},
		{"empty list", "D:P", nil, true},
		{"empty list without flags", "D:", nil, true},
		{"null DACL", "D:NO_ACCESS_CONTROL", nil, false},
		{"owner and group first", "O:LAG:S-1-5-21-1-2-3-513D:(A;ID;FA;;;SY)(A;ID;FA;;;LA)",
			[]entry{{"A", "SY"}, {"A", "LA"}}, true},
		{"owner alias ends in D", "O:DDD:P(A;;FA;;;SY)", []entry{{"A", "SY"}}, true},
		{"parenthesis before the DACL", "O:(A;;FA;;;WD)D:P", nil, false},
		{"no DACL", "O:BAG:SY", nil, false},
		{"SACL after the DACL", "D:P(A;;FA;;;SY)S:(AU;SA;FA;;;WD)", nil, false},
		{"empty", "", nil, false},
		{"unknown flag", "D:X(A;;FA;;;SY)", nil, false},
		{"open entry", "D:P(", nil, false},
		{"unclosed entry", "D:P(A;;FA;;;SY", nil, false},
		{"text after an entry", "D:P(A;;FA;;;SY)S:", nil, false},
		{"five fields", "D:(A;;FA;;SY)", nil, false},
		{"resource attribute", "D:(A;;FA;;;SY;(\"x\",TI,0,1))", nil, false},
		{"conditional", "D:(XA;;FA;;;WD;(Member_of {SID(BA)}))", nil, false},
		{"no type", "D:(;;FA;;;SY)", nil, false},
		{"no account", "D:(A;;FA;;;)", nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := parseDACL(c.sddl)
			if !c.ok {
				if !errors.Is(err, errSDDL) {
					t.Fatalf("parseDACL = %v, %v; want errSDDL", got, err)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, c.want) {
				t.Fatalf("parseDACL = %v, %v; want %v", got, err, c.want)
			}
		})
	}
}

// FuzzParseDACL checks that every entry parseDACL returns has a type and an account without the characters that
// separate entries and fields, so a crafted list cannot hide one entry inside another.
func FuzzParseDACL(f *testing.F) {
	for _, s := range []string{"D:P(A;;FA;;;SY)(A;;FA;;;BA)", "D:AI(A;ID;0x1200a9;;;BU)", "D:NO_ACCESS_CONTROL",
		"D:(A;;FA;;;SY;(x))", "D:P"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		entries, err := parseDACL(s)
		if err != nil {
			return
		}
		if strings.Count(s, "(") != len(entries) {
			t.Fatalf("%q: %d entries for %d parentheses", s, len(entries), strings.Count(s, "("))
		}
		_, dacl, _ := strings.Cut(s, "D:")
		if len(entries) > 0 && !strings.HasSuffix(dacl, ")") {
			t.Fatalf("%q: entries from text that does not end the DACL", s)
		}
		for _, e := range entries {
			if e.typ == "" || e.sid == "" || strings.ContainsAny(e.typ+e.sid, "();") {
				t.Fatalf("%q: entry %+v", s, e)
			}
		}
	})
}

func TestErrorText(t *testing.T) {
	err := error(&Error{})
	if err.Error() != ErrNotPrivate.Error() || !errors.Is(err, ErrNotPrivate) {
		t.Errorf("Error{} = %q", err)
	}
	err = &Error{Owner: true, detail: "the file belongs to user 2"}
	if err.Error() != "the file belongs to user 2" || !errors.Is(err, ErrNotPrivate) {
		t.Errorf("Error = %q", err)
	}
}
