// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package pypi

import (
	"errors"
	"strings"
	"testing"
)

// TestFileVersion reads the version from file names. want is the normal form; the key must be its key.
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
		{"foo-bar", "foo-bar-1.0.post1.tar.gz", "1.0.post1", nil},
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
		{"foo", "foo--1.0.tar.gz", "", errFileVersion},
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
		key, _ := testKey(tt.want)
		if got.normal != tt.want || got.key != key || !errors.Is(err, tt.err) {
			t.Errorf("fileVersion(%q, %q) = %+v, %v, want %q, %v", tt.project, tt.filename, got, err, tt.want, tt.err)
		}
	}
}
