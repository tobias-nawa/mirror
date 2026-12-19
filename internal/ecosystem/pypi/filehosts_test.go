// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package pypi

import (
	"slices"
	"testing"
)

func TestFileHosts(t *testing.T) {
	a := &Adapter{}
	if got := a.FileHosts("pypi.org"); !slices.Equal(got, []string{"files.pythonhosted.org"}) {
		t.Errorf("FileHosts(pypi.org) = %q", got)
	}
	for _, host := range []string{"", "files.pythonhosted.org", "mirror.example", "pypi.org.example"} {
		if got := a.FileHosts(host); got != nil {
			t.Errorf("FileHosts(%q) = %q, want none", host, got)
		}
	}
}
