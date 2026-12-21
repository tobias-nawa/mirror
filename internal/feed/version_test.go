// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package feed

import "testing"

func TestVersionKey(t *testing.T) {
	t.Parallel()
	tests := []struct {
		typ, version, want string
		ok                 bool
	}{
		{"go", "v1.2.3+incompatible", "1.2.3", true},
		{"npm", "1.0.0-rc.1+b", "1.0.0-rc.1", true},
		{"nuget", "01.2.0.0-RC.1+b", "1.2.0-rc.1", true},
		{"nuget", "1.2.3.4", "1.2.3.4", true},
		{"pypi", "1!2.0.0.Preview-3.REV.DEV7+Ub_001", "1!2rc3.post0.dev7+ub.1", true},
		{"pypi", "0.0", "0", true},
		{"maven", "0.0", "0", true},
		{"maven", "1..2", "", false},
		{"maven", "", "", false},
		{"oci", "1.0.0", "", false},
		{"", "1.0.0", "", false},
	}
	for _, tt := range tests {
		got, ok := versionKey(tt.typ, tt.version)
		if got != tt.want || ok != tt.ok {
			t.Errorf("versionKey(%q, %q) = %q, %v; want %q, %v", tt.typ, tt.version, got, ok, tt.want, tt.ok)
		}
	}
}
