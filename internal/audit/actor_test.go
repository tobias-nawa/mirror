// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package audit

import (
	"net/netip"
	"strings"
	"testing"
)

func TestActorForms(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		a    Actor
		want string
	}{
		{User(42), "user:42"},
		{Token("t1"), "token:t1"},
		{Local("ops", "1000"), "local:ops"},
		{Local("", "1000"), "local:1000"},
		{Local("o\x00ps", "S-1-5-21-1-2-3-1001"), "local:S-1-5-21-1-2-3-1001"},
		{Client(netip.MustParseAddr("::ffff:198.51.100.7")), "address:198.51.100.7"},
		{Client(netip.MustParseAddr("2001:db8::1")), "address:2001:db8::1"},
		{System, "system"},
		{User(-1), ""},
		{Client(netip.Addr{}), ""},
	} {
		if got := c.a.String(); got != c.want {
			t.Errorf("actor %q, want %q", got, c.want)
		}
		if c.want == "" {
			if !c.a.IsZero() {
				t.Errorf("%q is not the zero actor", c.want)
			}
			continue
		}
		parsed, err := ParseActor(c.want)
		if err != nil || parsed != c.a {
			t.Errorf("ParseActor(%q) = %v, %v", c.want, parsed, err)
		}
	}
}

func TestParseActorRefuses(t *testing.T) {
	t.Parallel()
	for _, s := range []string{
		"", "root", "user:", "user:0", "user:-1", "user:007", "user:x", "group:1", "address:1.2.3", "address:::ffff:1.2.3.4",
		"address:fe80::1%eth0", "token:" + strings.Repeat("t", maxActorID+1), "local:a\nb", "token:" + "mirror_" + "api_x",
		"System",
	} {
		if a, err := ParseActor(s); err == nil {
			t.Errorf("ParseActor(%q) = %v", s, a)
		}
	}
}
