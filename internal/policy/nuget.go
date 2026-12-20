// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package policy

import "errors"

var errNuGetName = errors.New("a NuGet package ID has 1 to 100 ASCII letters, digits, and _, " +
	"in runs joined by single . or -")

// maxNuGetID is MaxPackageIdLength of PackageIdValidator.cs in NuGet.Packaging; nuget.org takes at most 100
// characters (https://learn.microsoft.com/nuget/reference/nuspec#id).
const maxNuGetID = 100

// NormalizeNuGet lowercases a NuGet package ID: IDs are case-insensitive
// (https://learn.microsoft.com/nuget/reference/nuspec#id), and the client asks for the lower-case ID
// (https://learn.microsoft.com/nuget/api/package-base-address-resource). It refuses an ID outside the pattern
// ^\w+([.-]\w+)*$ of PackageIdValidator.cs in NuGet.Packaging with \w taken as ASCII, as the restricted character
// set of that file takes it: a non-ASCII letter in an ID can look like an ASCII one, and only ASCII has one rule
// for lower case in every client.
func NormalizeNuGet(name string) (string, error) {
	if name == "" || len(name) > maxNuGetID {
		return "", errNuGetName
	}
	b := []byte(name)
	for i, c := range b {
		switch {
		case 'A' <= c && c <= 'Z':
			b[i] = c + 'a' - 'A'
		case 'a' <= c && c <= 'z', '0' <= c && c <= '9', c == '_':
		case (c == '.' || c == '-') && i > 0 && i < len(b)-1 && b[i-1] != '.' && b[i-1] != '-':
		default:
			return "", errNuGetName
		}
	}
	return string(b), nil
}
