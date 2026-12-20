// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package cargo

import (
	"slices"
	"testing"
)

func TestFileHosts(t *testing.T) {
	a := &Adapter{}
	if got := a.FileHosts("index.crates.io"); !slices.Equal(got, []string{"static.crates.io"}) {
		t.Errorf("FileHosts(index.crates.io) = %q", got)
	}
	for _, host := range []string{"", "static.crates.io", "mirror.example", "index.crates.io.example"} {
		if got := a.FileHosts(host); got != nil {
			t.Errorf("FileHosts(%q) = %q, want none", host, got)
		}
	}
}
