// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package npm

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
)

// Limits on a shrinkwrap file. The lockfile format sets none.
const (
	// MaxShrinkwrapBytes bounds npm-shrinkwrap.json. The core reads the entry through internal/archive with this
	// entry size, and a larger file blocks the version (decision 0044). Starting value: the lockfile of a large
	// project is a few MB.
	MaxShrinkwrapBytes = 32 << 20
	// maxShrinkwrapEntries bounds the packages a shrinkwrap file names, all levels together. Starting value.
	maxShrinkwrapEntries = 100000
	// maxShrinkwrapDepth bounds the nesting of "dependencies" in lockfile version 1. Starting value.
	maxShrinkwrapDepth = 64
)

// shrinkwrapFile is the name npm reads in the folder of an unpacked package.
const shrinkwrapFile = "npm-shrinkwrap.json"

// registryHost is the host whose tarball URLs in a lockfile npm sends to the configured registry, mirror: the
// default of replace-registry-host is "npmjs", and "registry.npmjs.org is a magic value meaning the currently
// configured registry" (https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json#packages,
// https://docs.npmjs.com/cli/v11/using-npm/config#replace-registry-host).
const registryHost = "registry.npmjs.org"

var (
	errShrinkwrapSize    = errors.New("npm: the shrinkwrap file is over the size limit")
	errShrinkwrapEntries = errors.New("npm: the shrinkwrap file names too many packages")
	errShrinkwrapDepth   = errors.New("npm: the shrinkwrap file nests too deep")
	errShrinkwrapObject  = errors.New("npm: the shrinkwrap file is not a JSON object")
)

// IsShrinkwrapEntry reports whether name, an entry of an npm tarball, is the shrinkwrap file of the package. npm
// "strips one directory layer when installing the package", and that folder is "usually" called package/
// (https://docs.npmjs.com/cli/v11/commands/npm-install), so any first folder counts. The name is compared without
// case: on Windows and macOS npm opens NPM-SHRINKWRAP.JSON under the lower-case name.
func IsShrinkwrapEntry(name string) bool {
	_, rest, ok := strings.Cut(name, "/")
	return ok && strings.EqualFold(rest, shrinkwrapFile)
}

// ShrinkwrapExternal reads the content of npm-shrinkwrap.json and reports whether an entry names a source outside
// the registry (decision 0044): a resolved URL other than an https tarball URL of the registry, a version that is not
// a registry spec, a link to a folder, a package outside node_modules, or a bundled package. An entry that mirror
// cannot read counts as outside. An error means the file is over a limit or not JSON; the caller blocks the version.
//
// It reads both forms of the file: "packages" (lockfile version 2 and 3) and the nested "dependencies" (version 1
// and 2), each in full, because npm reads one of them by the lockfile version and mirror must not guess which.
// Development dependencies are read too.
func ShrinkwrapExternal(data []byte) (bool, error) {
	if len(data) > MaxShrinkwrapBytes {
		return true, errShrinkwrapSize
	}
	root, ok := object(data)
	if !ok {
		return true, errShrinkwrapObject
	}
	s := &shrinkwrap{}
	if raw, ok := root["packages"]; ok && !isNull(raw) {
		if s.packages(raw) {
			return true, s.err
		}
	}
	if raw, ok := root["dependencies"]; ok && !isNull(raw) {
		if s.dependencies(raw, 0) {
			return true, s.err
		}
	}
	return false, nil
}

// shrinkwrap counts the entries of one file and keeps the error that ended the read.
type shrinkwrap struct {
	entries int
	err     error
}

// next counts one entry and reports false past the limit.
func (s *shrinkwrap) next() bool {
	s.entries++
	if s.entries > maxShrinkwrapEntries {
		s.err = errShrinkwrapEntries
		return false
	}
	return true
}

// packages reads "packages", keyed by the folder of each package. The key "" is the package itself.
func (s *shrinkwrap) packages(raw json.RawMessage) bool {
	m, ok := object(raw)
	if !ok {
		return true
	}
	for key, v := range m {
		if !s.next() {
			return true
		}
		if key == "" {
			continue
		}
		e, ok := object(v)
		if !ok || !strings.HasPrefix(key, "node_modules/") || truthy(e["link"]) || truthy(e["inBundle"]) {
			return true
		}
		if !registryEntry(e, false) {
			return true
		}
	}
	return false
}

// dependencies reads the nested "dependencies" of lockfile version 1, keyed by the name of each package.
func (s *shrinkwrap) dependencies(raw json.RawMessage, depth int) bool {
	if depth >= maxShrinkwrapDepth {
		s.err = errShrinkwrapDepth
		return true
	}
	m, ok := object(raw)
	if !ok {
		return true
	}
	for _, v := range m {
		if !s.next() {
			return true
		}
		e, ok := object(v)
		if !ok || truthy(e["bundled"]) || !registryEntry(e, true) {
			return true
		}
		if sub, ok := e["dependencies"]; ok && !isNull(sub) && s.dependencies(sub, depth+1) {
			return true
		}
	}
	return false
}

// registryEntry reports whether npm fetches the package of one entry from the registry. In version 1 the version
// field holds the spec, such as a git URL; with needVersion an entry without one counts as outside.
func registryEntry(e map[string]json.RawMessage, needVersion bool) bool {
	if raw, ok := e["resolved"]; ok && !isNull(raw) {
		s, ok := str(raw)
		if !ok || !registryTarball(s) {
			return false
		}
	}
	raw, ok := e["version"]
	if !ok || isNull(raw) {
		return !needVersion && hasResolved(e)
	}
	s, ok := str(raw)
	return ok && registrySpec(s)
}

func hasResolved(e map[string]json.RawMessage) bool {
	raw, ok := e["resolved"]
	return ok && !isNull(raw)
}

// registryTarball reports an https URL on the registry host, without a port, user, query, or fragment.
func registryTarball(s string) bool {
	if len(s) > maxURLLen || strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return false
	}
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host == registryHost && u.User == nil && u.Opaque == "" &&
		u.RawQuery == "" && u.Fragment == "" && !strings.ContainsAny(s, "?#")
}

func isNull(raw json.RawMessage) bool {
	return string(bytes.TrimSpace(raw)) == "null"
}
