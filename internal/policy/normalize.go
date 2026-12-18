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
	errUppercase    = errors.New("an npm package name cannot hold an uppercase letter")
	errPyPIChar     = errors.New("a PyPI name holds only ASCII letters, digits, and the characters . _ -")
)

// NormalizeExact keeps the name as it is. Go module paths are case-sensitive: the module proxy protocol encodes an
// uppercase letter as "!" and the lowercase letter, so two paths that differ in case are two modules
// (https://go.dev/ref/mod#goproxy-protocol).
func NormalizeExact(name string) (string, error) {
	return name, nil
}

// NormalizeNPM refuses a name with an uppercase letter and keeps every other name. A new npm package name must not
// have uppercase letters (https://docs.npmjs.com/cli/configuring-npm/package-json#name).
func NormalizeNPM(name string) (string, error) {
	if strings.ContainsFunc(name, func(r rune) bool { return 'A' <= r && r <= 'Z' }) {
		return "", errUppercase
	}
	return name, nil
}

// NormalizePyPI applies the normalized name of PEP 503: every run of ".", "_", and "-" becomes one "-", and the name
// is lowercased (https://peps.python.org/pep-0503/#normalized-names). It refuses a character that a project name
// cannot hold (https://packaging.python.org/en/latest/specifications/name-normalization/).
func NormalizePyPI(name string) (string, error) {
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

func hasSpaceOrControl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) })
}

// normalizeName normalizes a name or a name prefix with a trailing "*". A space is refused before the normalizer
// runs: "event-stream " would otherwise be a deny entry that names no package.
func normalizeName(norm Normalizer, name string) (string, error) {
	if hasSpaceOrControl(name) {
		return "", fmt.Errorf("name %q: %w", name, errSpace)
	}
	base, prefix := strings.CutSuffix(name, "*")
	out, err := norm(base)
	if err != nil {
		return "", fmt.Errorf("name %q: %w", name, err)
	}
	if prefix {
		out += "*"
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

// normalizeLayers returns a copy of the layers with every name normalized.
func normalizeLayers(l Layers) (Layers, error) {
	norm := l.Type.Normalize
	if norm == nil {
		return l, errNoNormalizer
	}
	var errs []error
	entries := func(in []Entry) []Entry {
		out := make([]Entry, len(in))
		for i, e := range in {
			out[i] = e
			out[i].Package, errs = collect(errs, norm, e.Package)
		}
		return out
	}
	grants := func(in []Grant) []Grant {
		out := make([]Grant, len(in))
		for i, g := range in {
			out[i] = g
			out[i].Package, errs = collect(errs, norm, g.Package)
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
	l.Type.Deny, l.Type.Allow = entries(l.Type.Deny), entries(l.Type.Allow)
	l.Mirror.Deny, l.Mirror.Allow = entries(l.Mirror.Deny), entries(l.Mirror.Allow)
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
