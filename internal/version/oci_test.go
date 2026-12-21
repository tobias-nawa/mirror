// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package version

import (
	"strings"
	"testing"
)

func TestOCIKey(t *testing.T) {
	digest := "sha256:" + strings.Repeat("ab", 32)
	for _, v := range []string{"3", "latest", "_x", "v1.2.3-rc.1", strings.Repeat("a", 128), digest} {
		if got, err := OCIKey(v); err != nil || got != v {
			t.Errorf("OCIKey(%q) = %q, %v", v, got, err)
		}
	}
	for _, v := range []string{"", "-x", ".x", strings.Repeat("a", 129), "a b", "sha256:" + strings.Repeat("A", 64),
		"sha512:" + strings.Repeat("a", 128), "sha256:abc"} {
		if _, err := OCIKey(v); err != ErrOCI {
			t.Errorf("OCIKey(%q) = %v", v, err)
		}
	}
}
