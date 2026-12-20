// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package feed

import "strings"

// directories maps a package type to its directory in the OSV export, which is the OSV ecosystem name
// (https://google.github.io/osv.dev/data/, the list at gs://osv-vulnerabilities/ecosystems.txt). Every
// "Maven:<repository>" ecosystem is in the Maven directory.
var directories = map[string]string{
	"go":    "Go",
	"npm":   "npm",
	"pypi":  "PyPI",
	"cargo": "crates.io",
	"maven": "Maven",
	"nuget": "NuGet",
}

// nameKey returns the name in the form the package type compares, the form the adapter of the type writes into a
// hash record. It must give the result of the name rule of the type in internal/policy for every name that rule
// accepts. "*" stays "*".
//
//   - PyPI: PEP 503, every run of ".", "_", and "-" becomes "-", lower case
//     (https://peps.python.org/pep-0503/#normalized-names).
//   - Cargo: lower case, "_" written as "-" (https://doc.rust-lang.org/cargo/reference/registry-index.html, "Name
//     restrictions").
//   - NuGet: lower case (https://learn.microsoft.com/nuget/reference/nuspec#id).
//   - Go, npm, Maven: as written. Go module paths and npm names are case-sensitive.
//
// Only ASCII letters change case: the name rules of Cargo and NuGet refuse other letters, so a record that spells a
// name with them names no package a client can ask for.
func nameKey(typ, name string) string {
	switch typ {
	case "pypi":
		return pep503(name)
	case "cargo":
		return strings.ReplaceAll(asciiLower(name), "_", "-")
	case "nuget":
		return asciiLower(name)
	}
	return name
}

func pep503(name string) string {
	var b strings.Builder
	inRun := false
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c == '.' || c == '_' || c == '-' {
			if !inRun {
				b.WriteByte('-')
			}
			inRun = true
			continue
		}
		inRun = false
		b.WriteByte(lowerByte(c))
	}
	return b.String()
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		b[i] = lowerByte(c)
	}
	return string(b)
}

func lowerByte(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}
