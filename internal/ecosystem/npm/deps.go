// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package npm

import (
	"bytes"
	"encoding/json"
	"strings"
	"unicode/utf8"
)

// installedDeps are the dependency fields that npm installs for a package from the registry. devDependencies are
// installed for the root project only (https://docs.npmjs.com/cli/configuring-npm/package-json#devdependencies).
var installedDeps = []string{"dependencies", "optionalDependencies", "peerDependencies"}

// externalSources reports a version that makes npm install code that mirror did not check (decision 0044): a
// dependency whose spec is not a registry spec, bundled dependencies, which arrive inside the tarball, or a
// shrinkwrap file (_hasShrinkwrap, @npmcli/arborist 9.7.0, lib/node.js). A dependency field that is not an object
// counts too: mirror cannot say what npm makes of it.
//
// The package document only says that a shrinkwrap file exists, not what it names, so every version with one counts
// here. ShrinkwrapExternal reads the file itself once the core has read it from the tarball through
// internal/archive.
func externalSources(m map[string]json.RawMessage) bool {
	if truthy(m["_hasShrinkwrap"]) || bundles(m["bundleDependencies"]) || bundles(m["bundledDependencies"]) {
		return true
	}
	for _, field := range installedDeps {
		raw, ok := m[field]
		if !ok || string(raw) == "null" {
			continue
		}
		deps, ok := object(raw)
		if !ok {
			return true
		}
		for _, spec := range deps {
			s, ok := str(spec)
			if !ok || !registrySpec(s) {
				return true
			}
		}
	}
	return false
}

// bundles reports bundled dependencies: npm packs the listed dependencies, or all of them for true, into the
// tarball (https://docs.npmjs.com/cli/v11/configuring-npm/package-json#bundledependencies). An empty list bundles
// nothing. Any other value counts, as in JavaScript, when it is truthy: mirror cannot say what npm makes of it.
func bundles(v json.RawMessage) bool {
	v = bytes.TrimSpace(v)
	if len(v) > 0 && v[0] == '[' {
		var list []json.RawMessage
		return json.Unmarshal(v, &list) != nil || len(list) > 0
	}
	return truthy(v)
}

// registrySpec reports whether npm resolves spec through the registry. npm-package-arg 13.0.2 (lib/npa.js,
// resolve) takes a spec in this order: "file:" or a leading ".", "~/", "/", or drive letter is a folder or file;
// "npm:" is an alias; a hosted git shortcut or anything that starts with a scheme ("<letters>:") is git or a URL;
// a spec with a slash or ending in .tgz, .tar.gz, or .tar is a file (see fileSuffix). Only the rest goes to the
// registry, as a
// version, a range, or a dist-tag (fromRegistry). A semver range and a dist-tag hold no ":", "/", or "\", so a
// spec with one of them, or with a leading ".", is never taken as a registry spec here. An alias counts when its
// target is "<name>" or "<name>@<registry spec>" (fromAlias).
func registrySpec(spec string) bool {
	if rest, ok := cutPrefixFold(spec, "npm:"); ok {
		return aliasTarget(rest)
	}
	return plainSpec(spec)
}

// plainSpec reports a spec that is a version, a range, or a dist-tag.
func plainSpec(spec string) bool {
	s := strings.TrimSpace(spec)
	if strings.ContainsAny(s, ":/\\") || strings.HasPrefix(s, ".") {
		return false
	}
	return !fileSuffix(strings.ToLower(s))
}

// fileSuffix reports a lower-case spec that npm takes as a tarball file by its ending. npm-package-arg 13.0.2
// (lib/npa.js, isFilespec) matches /[.](?:tgz|tar[.]gz|tar)$/i, but 12.0.2, which npm 10 ships, matches
// /[.](?:tgz|tar.gz|tar)$/i: its unescaped dot takes any one character, so "x.tarxgz" and "a.tar-gz" are files
// there too. mirror follows the wider form, with any one character, not byte, in that place.
func fileSuffix(l string) bool {
	if strings.HasSuffix(l, ".tgz") || strings.HasSuffix(l, ".tar") {
		return true
	}
	rest, ok := strings.CutSuffix(l, "gz")
	if !ok || rest == "" {
		return false
	}
	_, size := utf8.DecodeLastRuneInString(rest)
	return strings.HasSuffix(rest[:len(rest)-size], ".tar")
}

// aliasTarget checks the part after "npm:". The name ends at the first "@" after the first byte, as in npa.
func aliasTarget(s string) bool {
	name, spec := s, ""
	if i := strings.IndexByte(s[min(len(s), 1):], '@'); i >= 0 {
		name, spec = s[:i+1], s[i+2:]
	}
	if !checkName(name) {
		return false
	}
	return spec == "" || plainSpec(spec) // a nested "npm:" has a colon
}

func cutPrefixFold(s, prefix string) (string, bool) {
	if len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix) {
		return s[len(prefix):], true
	}
	return s, false
}
