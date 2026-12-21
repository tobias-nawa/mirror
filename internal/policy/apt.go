// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package policy

import "errors"

var errAPTName = errors.New("a Debian package name has 2 to 256 characters: lower-case letters, digits, and " +
	"+ - ., with a letter or a digit first")

// maxAPTName bounds a Debian package name. Debian Policy sets no limit. Starting value.
const maxAPTName = 256

// NormalizeAPT keeps a Debian package name as it is and refuses one that breaks the rule of Debian Policy 5.6.1:
// "Package names [...] must consist only of lower case letters (a-z), digits (0-9), plus (+) and minus (-) signs,
// and periods (.). They must be at least two characters long and must start with an alphanumeric character." The
// rule is the same for binary packages (5.6.7).
func NormalizeAPT(name string) (string, error) {
	if len(name) < 2 || len(name) > maxAPTName {
		return "", errAPTName
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		alnum := 'a' <= c && c <= 'z' || '0' <= c && c <= '9'
		if !alnum && (i == 0 || c != '+' && c != '-' && c != '.') {
			return "", errAPTName
		}
	}
	return name, nil
}
