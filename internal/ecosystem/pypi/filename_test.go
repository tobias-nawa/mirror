// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package pypi

import (
	"errors"
	"strings"
	"testing"
)

func TestFileVersion(t *testing.T) {
	tests := []struct {
		project, filename, want string
		err                     error
	}{
		{"requests", "requests-2.34.2-py3-none-any.whl", "2.34.2", nil},
		{"requests", "requests-2.34.2.tar.gz", "2.34.2", nil},
		{"zope-interface", "zope.interface-5.0.0-cp39-cp39-manylinux2010_x86_64.whl", "5.0.0", nil},
		{"numpy", "numpy-2.0.0-1-cp312-cp312-win_amd64.whl", "2.0.0", nil},
		{"python-dateutil", "python-dateutil-2.8.2.tar.gz", "2.8.2", nil},
		{"python-dateutil", "python_dateutil-2.9.0.post0-py2.py3-none-any.whl", "2.9.0.post0", nil},
		{"foo-bar", "foo-bar-1.0-1.tar.gz", "1.0.post1", nil},
		{"foo", "foo-1.0RC1.zip", "1.0rc1", nil},
		{"foo", "Foo-1!2.0.tgz", "1!2.0", nil},
		{"foo", "foo-1.0+local.1.tar.bz2", "1.0+local.1", nil},
		{"foo", "foo-1.0.tbz", "1.0", nil},
		{"foo", "foo-1.0.tar.xz", "1.0", nil},
		{"foo", "foo-1.0.txz", "1.0", nil},
		{"foo", "foo-1.0.tar", "1.0", nil},
		{"foo", "foo-bar-1.0.tar.gz", "", errFileVersion},
		{"foo-bar", "foo-1.0.tar.gz", "", errOtherName},
		{"foo", "bar-1.0.tar.gz", "", errOtherName},
		{"foo", "foo.tar.gz", "", errOtherName},
		{"foo", "foo-1.0-py3-none-any-x-y.whl", "", errWheelName},
		{"foo", "foo-1.0-x-py3-none-any.whl", "", errWheelName},
		{"foo", "foo-1.0--none-any.whl", "", errWheelName},
		{"foo", "foo-1.0-py3-none.whl", "", errWheelName},
		{"foo", "bar-1.0-py3-none-any.whl", "", errOtherName},
		{"foo", "foo-one-py3-none-any.whl", "", errFileVersion},
		{"foo", "foo-1.0.exe", "", errFileType},
		{"foo", "foo-1.0.tar.gz.asc", "", errFileType},
		{"foo", "foo 1.0.tar.gz", "", errFilename},
		{"foo", "-foo-1.0.tar.gz", "", errFilename},
		{"foo", "", "", errFilename},
		{"foo", "foo-1.0" + strings.Repeat("0", maxFilenameLen) + ".tar.gz", "", errFilename},
	}
	a := newAdapter(t)
	for _, tt := range tests {
		got, err := a.fileVersion(tt.project, tt.filename)
		if got != tt.want || !errors.Is(err, tt.err) {
			t.Errorf("fileVersion(%q, %q) = %q, %v, want %q, %v", tt.project, tt.filename, got, err, tt.want, tt.err)
		}
	}
}

// TestNormalizeVersion covers every rule of "Normalization" in the version specifiers specification, with its
// own examples.
func TestNormalizeVersion(t *testing.T) {
	tests := []struct{ in, want string }{
		{"1.0", "1.0"},
		{"1.1RC1", "1.1rc1"},
		{"00", "0"},
		{"09000", "9000"},
		{"1.0+foo0100", "1.0+foo0100"},
		{"1.1.a1", "1.1a1"},
		{"1.1-a1", "1.1a1"},
		{"1.0a.1", "1.0a1"},
		{"1.1alpha1", "1.1a1"},
		{"1.1beta2", "1.1b2"},
		{"1.1c3", "1.1rc3"},
		{"1.0pre4", "1.0rc4"},
		{"1.0preview4", "1.0rc4"},
		{"1.2a", "1.2a0"},
		{"1.2-post2", "1.2.post2"},
		{"1.2post2", "1.2.post2"},
		{"1.2.post-2", "1.2.post2"},
		{"1.0-r4", "1.0.post4"},
		{"1.0rev4", "1.0.post4"},
		{"1.2.post", "1.2.post0"},
		{"1.0-1", "1.0.post1"},
		{"1.2-dev2", "1.2.dev2"},
		{"1.2dev2", "1.2.dev2"},
		{"1.2.dev", "1.2.dev0"},
		{"1.0+ubuntu-1", "1.0+ubuntu.1"},
		{"1.0+Ubuntu_1", "1.0+ubuntu.1"},
		{"v1.0", "1.0"},
		{"V1.0", "1.0"},
		{"0!1.0", "1.0"},
		{"01!1.0", "1!1.0"},
		{"1.0a1.post2.dev3", "1.0a1.post2.dev3"},
		{"2.9.0.post0", "2.9.0.post0"},
	}
	for _, tt := range tests {
		got, ok := normalizeVersion(tt.in)
		if !ok || got != tt.want {
			t.Errorf("normalizeVersion(%q) = %q, %v, want %q", tt.in, got, ok, tt.want)
		}
	}
	for _, bad := range []string{"", "1.0-", "latest", "1.0 ", " 1.0", "1..0", "1.0+", "1.0+a..b", "vv1.0",
		"1.0.dev.post1", "1!", "a1", "1.0_", "1.0+local+x"} {
		if got, ok := normalizeVersion(bad); ok {
			t.Errorf("normalizeVersion(%q) = %q, want no version", bad, got)
		}
	}
}
