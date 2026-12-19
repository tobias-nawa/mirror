// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package safetext

import (
	"errors"
	"strings"
	"testing"
)

func TestCheck(t *testing.T) {
	cases := []struct {
		name, in string
		limit    int
		want     error
	}{
		{"plain", "a reason, with punctuation: 1.0", 64, nil},
		{"empty", "", 0, nil},
		{"umlaut", "f\u00fcr", 64, nil},
		{"at the limit", strings.Repeat("a", 8), 8, nil},
		{"over the limit", strings.Repeat("a", 9), 8, ErrTooLong},
		{"invalid UTF-8", "a\xffb", 64, ErrNotUTF8},
		{"pull token", "use " + "mirror_" + "pull_x", 64, ErrToken},
		{"api token in upper case", "MIRROR_" + "API_x", 64, ErrToken},
		{"token split by a zero-width space", "mirror_\u200b" + "pull_x", 64, ErrToken},
		{"tab", "a\tb", 64, ErrControl},
		{"line break", "a\nb", 64, ErrControl},
		{"zero-width space", "a\u200bb", 64, ErrControl},
		{"right-to-left override", "a\u202eb", 64, ErrControl},
		{"line separator", "a\u2028b", 64, ErrControl},
		{"paragraph separator", "a\u2029b", 64, ErrControl},
		{"byte order mark", "\ufeffa", 64, ErrControl},
	}
	for _, c := range cases {
		if err := Check(c.in, c.limit); !errors.Is(err, c.want) || (c.want == nil) != (err == nil) {
			t.Errorf("%s: Check = %v, want %v", c.name, err, c.want)
		}
	}
}
