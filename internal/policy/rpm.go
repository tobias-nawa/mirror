// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package policy

import "errors"

var errRPMName = errors.New("an RPM name has 1 to 256 ASCII letters, digits, and the characters . - _ +, with a " +
	"letter, a digit, or _ first")

// maxRPMName bounds an RPM package name. rpm sets no limit of its own. Starting value.
const maxRPMName = 256

// NormalizeRPM keeps an RPM package name as it is, case included: rpm and dnf hold "Foo" and "foo" apart. It refuses
// a name that rpmbuild 6.0.2 refuses in the Name tag (tested on 2026-12-21): only ASCII letters, digits, and
// . - _ +, with a letter, a digit, or "_" first.
func NormalizeRPM(name string) (string, error) {
	if name == "" || len(name) > maxRPMName {
		return "", errRPMName
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		alnum := isASCIILetter(c) || '0' <= c && c <= '9'
		switch {
		case alnum, c == '_':
		case i > 0 && (c == '.' || c == '-' || c == '+'):
		default:
			return "", errRPMName
		}
	}
	return name, nil
}
