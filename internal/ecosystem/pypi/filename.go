// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package pypi

import (
	"errors"
	"strings"
)

// sdistExtensions are the source distribution formats that pip installs (SUPPORTED_EXTENSIONS in
// pip/_internal/utils/filetypes.py, pip 26.0.1, without .whl and the lzma forms). The specification of source
// distributions names .tar.gz; the others are older uploads
// (https://packaging.python.org/en/latest/specifications/source-distribution-format/). Eggs, Windows installers,
// and other old formats are not offered: no current client installs them.
var sdistExtensions = []string{".tar.gz", ".tgz", ".zip", ".tar.bz2", ".tbz", ".tar.xz", ".txz", ".tar"}

const wheelExtension = ".whl"

var (
	errFilename    = errors.New("a file name has only ASCII letters, digits, and the characters . _ - + !")
	errFileType    = errors.New("the file is neither a wheel nor a source distribution that pip installs")
	errWheelName   = errors.New("the wheel name does not have the form name-version(-build)-python-abi-platform.whl")
	errOtherName   = errors.New("the file name starts with the name of another project")
	errFileVersion = errors.New("the version in the file name is not a valid version")
)

// validFilename checks the characters of a file name. A wheel or source distribution name holds letters, digits,
// ".", "_", "-", and in a version "+" and "!" ("File name convention" in
// https://packaging.python.org/en/latest/specifications/binary-distribution-format/). No "/", "\", "%", or space
// can reach a URL or a log line.
func validFilename(s string) bool {
	if s == "" || len(s) > maxFilenameLen || s[0] == '.' || s[0] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("._-+!", c) >= 0) {
			return false
		}
	}
	return true
}

// fileVersion is the version of a distribution file in two forms.
type fileVersion struct {
	normal string // the PEP 440 normal form, which the adapter reports
	key    string // the PEP 440 key, by which the adapter groups files
}

// fileVersion returns the version of a distribution file of project, read from its name as pip reads it. The
// simple API lists files without their version, so the name is the only place it is stated.
func (a *Adapter) fileVersion(project, filename string) (fileVersion, error) {
	if !validFilename(filename) {
		return fileVersion{}, errFilename
	}
	if stem, ok := strings.CutSuffix(filename, wheelExtension); ok {
		return a.wheelVersion(project, stem)
	}
	lower := strings.ToLower(filename)
	for _, ext := range sdistExtensions {
		if strings.HasSuffix(lower, ext) {
			return a.sdistVersion(project, filename[:len(filename)-len(ext)])
		}
	}
	return fileVersion{}, errFileType
}

// wheelVersion reads "{name}-{version}(-{build})?-{python}-{abi}-{platform}" (the binary distribution format):
// a name and a version hold no "-", and a build tag starts with a digit.
func (a *Adapter) wheelVersion(project, stem string) (fileVersion, error) {
	parts := strings.Split(stem, "-")
	if len(parts) != 5 && len(parts) != 6 {
		return fileVersion{}, errWheelName
	}
	for _, p := range parts {
		if p == "" {
			return fileVersion{}, errWheelName
		}
	}
	if len(parts) == 6 && (parts[2][0] < '0' || parts[2][0] > '9') {
		return fileVersion{}, errWheelName
	}
	if !a.sameName(parts[0], project) {
		return fileVersion{}, errOtherName
	}
	return a.version(parts[1])
}

// sdistVersion reads "{name}-{version}". An old source distribution can have a "-" in its name, as in
// "python-dateutil-2.8.2", so the name is the part before the first "-" whose normalized form is the project, as
// pip finds it (_find_name_version_sep in pip/_internal/index/package_finder.py). At most one "-" can end such a
// part: a longer part normalizes to a longer name or ends with a "-", which no valid name does.
func (a *Adapter) sdistVersion(project, stem string) (fileVersion, error) {
	for i := 0; i < len(stem); i++ {
		if stem[i] != '-' || !a.sameName(stem[:i], project) {
			continue
		}
		return a.version(stem[i+1:])
	}
	return fileVersion{}, errOtherName
}

// version returns both forms of a version from a file name. A string that is no version gives errFileVersion: pip
// ignores such files, and the policy cannot match an entry against one.
func (a *Adapter) version(v string) (fileVersion, error) {
	normal, err1 := a.versionNormal(v)
	key, err2 := a.versionKey(v)
	if err1 != nil || err2 != nil || normal == "" || key == "" {
		return fileVersion{}, errFileVersion
	}
	return fileVersion{normal: normal, key: key}, nil
}
