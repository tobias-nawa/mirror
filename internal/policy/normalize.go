// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package policy

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
)

// Normalizer maps a package name, or the part of a name prefix before the "*", to the one form that the package
// type compares. It returns an error for a name the package type refuses. The adapter of each package type supplies
// it, so a deny entry written as "Event_Stream" blocks the package the client asks for as "event-stream".
type Normalizer func(name string) (string, error)

var (
	errNoNormalizer = errors.New("the package type has no name normalizer")
	errSpace        = errors.New("a name cannot hold a space or a control character")
	errNPMName      = errors.New("not an npm package name: ASCII letters, digits, and - _ . ! ~ * ' ( ), " +
		"with an optional @scope/")
	errPrefixEnd = errors.New("the normalizer changed the end of a name prefix")
	errPyPIChar  = errors.New("a PyPI name holds only ASCII letters, digits, and the characters . _ -, " +
		"with a letter or a digit first and last")
	errCargoName = errors.New("a crate name has 1 to 64 ASCII letters, digits, - and _, with a letter first")
)

// NormalizeExact keeps the name as it is. Go module paths are case-sensitive: the module proxy protocol encodes an
// uppercase letter as "!" and the lowercase letter, so two paths that differ in case are two modules
// (https://go.dev/ref/mod#goproxy-protocol).
func NormalizeExact(name string) (string, error) {
	return name, nil
}

// NormalizeNPM keeps the name as it is, case included, and refuses what can never be an npm package name. The
// rule "no uppercase letters" holds for new names only: older packages such as JSONStream keep their uppercase
// letters, and the registry holds them apart from the lowercase spelling, so folding the case would let a deny entry
// for one block the other. The rules are those that the adapter of internal/ecosystem/npm applies to a request,
// after validate-npm-package-name 7.0.2 for old packages (lib/index.js, validForOldPackages): at most 214
// characters with the scope (https://docs.npmjs.com/cli/configuring-npm/package-json#name), no leading ".", "-", or
// "_", not "node_modules" or "favicon.ico", only the characters that encodeURIComponent leaves as they are, and a
// scope and a name after it that do not start with ".".
func NormalizeNPM(name string) (string, error) {
	const maxLen = 214
	switch {
	case name == "" || len(name) > maxLen || strings.IndexByte(".-_", name[0]) >= 0:
		return "", errNPMName
	case strings.EqualFold(name, "node_modules") || strings.EqualFold(name, "favicon.ico"):
		return "", errNPMName
	}
	parts := []string{name}
	if scoped, ok := strings.CutPrefix(name, "@"); ok {
		scope, pkg, found := strings.Cut(scoped, "/")
		if !found {
			return "", errNPMName
		}
		parts = []string{scope, pkg}
	}
	for _, p := range parts {
		if p == "" || p[0] == '.' || !uriSafe(p) {
			return "", errNPMName
		}
	}
	return name, nil
}

// uriSafe reports whether encodeURIComponent leaves s unchanged: ASCII letters, digits, and - _ . ! ~ * ' ( )
// (ECMA-262, section 19.2.6.5).
func uriSafe(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("-_.!~*'()",
			c) >= 0) {
			return false
		}
	}
	return true
}

// NormalizePyPI applies the normalized name of PEP 503: every run of ".", "_", and "-" becomes one "-", and the name
// is lowercased (https://peps.python.org/pep-0503/#normalized-names). It refuses a name outside the name syntax of
// PEP 508, ^([A-Z0-9]|[A-Z0-9][A-Z0-9._-]*[A-Z0-9])$ without regard to case
// (https://packaging.python.org/en/latest/specifications/name-normalization/): a project name starts and ends
// with a letter or a digit.
func NormalizePyPI(name string) (string, error) {
	if name == "" || !pypiEnd(name[0]) || !pypiEnd(name[len(name)-1]) {
		return "", errPyPIChar
	}
	var b strings.Builder
	inRun := false
	for _, r := range name {
		switch {
		case r == '.' || r == '_' || r == '-':
			if !inRun {
				b.WriteByte('-')
			}
			inRun = true
			continue
		case 'A' <= r && r <= 'Z':
			r += 'a' - 'A'
		case ('a' <= r && r <= 'z') || ('0' <= r && r <= '9'):
		default:
			return "", errPyPIChar
		}
		inRun = false
		b.WriteRune(r)
	}
	return b.String(), nil
}

// maxCargoName is the longest crate name crates.io takes: "max 64"
// (https://doc.rust-lang.org/cargo/reference/registry-index.html, "Name restrictions").
const maxCargoName = 64

// NormalizeCargo lowercases a crate name and writes every "_" as "-". The folding follows the name rules of
// crates.io, which has "case-insensitive collision detection" and "prevent[s] differences of - vs _"
// (registry-index.html, "Name restrictions"); cargo asks for the index file of the lower-case name. It refuses a
// name that crates.io refuses: only ASCII, only alphanumeric, "-", and "_", the first character alphabetic, and at
// most 64 characters. Another registry may hold two crates that fold to one name, such as foo_bar and foo-bar.
// They are never merged: the Cargo adapter refuses an index file that names its crate in two spellings, and two
// crates with one name and version end in a hash mismatch in the core.
func NormalizeCargo(name string) (string, error) {
	if name == "" || len(name) > maxCargoName || !isASCIILetter(name[0]) {
		return "", errCargoName
	}
	b := []byte(name)
	for i, c := range b {
		switch {
		case 'A' <= c && c <= 'Z':
			b[i] = c + 'a' - 'A'
		case c == '_':
			b[i] = '-'
		case 'a' <= c && c <= 'z', '0' <= c && c <= '9', c == '-':
		default:
			return "", errCargoName
		}
	}
	return string(b), nil
}

func pypiEnd(c byte) bool { return isASCIILetter(c) || '0' <= c && c <= '9' }

func isASCIILetter(c byte) bool { return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' }

func hasSpaceOrControl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) })
}

// normalizeName normalizes a name or a name prefix with a trailing "*". A space is refused before the normalizer
// runs: "event-stream " would otherwise be a deny entry that names no package. A prefix is the start of a name, so
// the normalizer sees it with one letter appended: the rules for a whole name, such as "a scope needs a name", then
// do not refuse a prefix like "@acme/".
func normalizeName(norm Normalizer, name string) (string, error) {
	if hasSpaceOrControl(name) {
		return "", fmt.Errorf("name %q: %w", name, errSpace)
	}
	base, prefix := strings.CutSuffix(name, "*")
	if prefix {
		base += "a"
	}
	out, err := norm(base)
	if err != nil {
		return "", fmt.Errorf("name %q: %w", name, err)
	}
	if prefix {
		start, ok := strings.CutSuffix(out, "a")
		if !ok {
			return "", fmt.Errorf("name %q: %w", name, errPrefixEnd)
		}
		out = start + "*"
	}
	return out, nil
}

// isNormalized reports whether a requested name is in the form the policy compares. A name the normalizer would
// change could miss a deny entry, so Decide blocks it.
func (p *Policy) isNormalized(name string) bool {
	if name == "" || strings.Contains(name, "*") || hasSpaceOrControl(name) {
		return false
	}
	out, err := p.normalize(name)
	return err == nil && out == name
}

// normalizeLayers returns a copy of the layers with every name normalized and every version turned into its key:
// the deny key in a deny entry, the exact key everywhere else.
func normalizeLayers(l Layers) (Layers, error) {
	norm, denyKey, exactKey := l.Type.Normalize, l.Type.DenyKey, l.Type.ExactKey
	if norm == nil {
		return l, errNoNormalizer
	}
	if denyKey == nil || exactKey == nil {
		return l, errNoVersionKey
	}
	var errs []error
	entries := func(in []Entry, key VersionKey) []Entry {
		out := make([]Entry, len(in))
		for i, e := range in {
			out[i] = e
			out[i].Package, errs = collect(errs, norm, e.Package)
			out[i].Version, errs = collectVersion(errs, key, e.Version)
		}
		return out
	}
	grants := func(in []Grant) []Grant {
		out := make([]Grant, len(in))
		for i, g := range in {
			out[i] = g
			out[i].Package, errs = collect(errs, norm, g.Package)
			out[i].Version, errs = collectVersion(errs, exactKey, g.Version)
		}
		return out
	}
	names := func(in []string) []string {
		out := make([]string, len(in))
		for i, n := range in {
			out[i], errs = collect(errs, norm, n)
		}
		return out
	}
	l.Type.Deny, l.Type.Allow = entries(l.Type.Deny, denyKey), entries(l.Type.Allow, exactKey)
	l.Mirror.Deny, l.Mirror.Allow = entries(l.Mirror.Deny, denyKey), entries(l.Mirror.Allow, exactKey)
	l.Mirror.Exemptions, l.Mirror.MalwareReleases = grants(l.Mirror.Exemptions), grants(l.Mirror.MalwareReleases)
	l.Type.PrivateNamespaces = names(l.Type.PrivateNamespaces)
	l.Mirror.ServePrivateNamespaces = names(l.Mirror.ServePrivateNamespaces)
	packages := make([]PackageLayer, len(l.Packages))
	for i, p := range l.Packages {
		packages[i] = p
		packages[i].Package, errs = collect(errs, norm, p.Package)
	}
	l.Packages = packages
	return l, errors.Join(errs...)
}

// collect normalizes one name and adds its error to errs.
func collect(errs []error, norm Normalizer, name string) (string, []error) {
	out, err := normalizeName(norm, name)
	if err != nil {
		errs = append(errs, err)
	}
	return out, errs
}
