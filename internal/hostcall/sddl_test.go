// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package hostcall

import (
	"errors"
	"reflect"
	"testing"
)

func TestParseDACL(t *testing.T) {
	for _, c := range []struct {
		in   string
		want []aceText
		err  bool
	}{
		{"O:SYD:P(A;OICI;FA;;;SY)(D;;FA;;;WD)", []aceText{{"A", "SY"}, {"D", "WD"}}, false},
		{"D:PAI", nil, false},
		{"O:BAG:SYD:(A;;0x120083;;;S-1-5-32-545)", []aceText{{"A", "S-1-5-32-545"}}, false},
		{"O:SY", nil, true},
		{"D:NO_ACCESS_CONTROL", nil, true},
		{"D:(A;;FA;;;SY", nil, true},
		{"D:(A;;FA;;;SY)x", nil, true},
		{"D:(A;;FA;;SY)", nil, true},
		{"D:(XA;;FA;;;SY;(x))", nil, true},
		{"O:(x)D:(A;;FA;;;SY)", nil, true},
	} {
		got, err := parseDACL(c.in)
		if (err != nil) != c.err || (err != nil && !errors.Is(err, errSDDL)) || !reflect.DeepEqual(got, c.want) {
			t.Errorf("parseDACL(%q) = %v, %v", c.in, got, err)
		}
	}
}
