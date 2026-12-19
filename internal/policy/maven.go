// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package policy

import (
	"errors"
	"strings"
)

var errMavenName = errors.New(`a Maven name is "<groupId>:<artifactId>": a groupId of dot-separated parts of ` +
	`ASCII letters, digits, - and _, and an artifactId of ASCII letters, digits, ., - and _ that does not start with .`)

// maxMavenName bounds a Maven name. The model sets no limit. Starting value.
const maxMavenName = 512

// NormalizeMaven keeps a Maven name as it is and refuses what can never be one. A name is "<groupId>:<artifactId>",
// the form Maven prints a coordinate in. Case stays: a repository is a tree of paths, and Maven Central answers
// JUnit/junit with 404 where junit/junit exists (tested with curl on 2026-12-18), so two names that differ in case
// are two packages.
//
// The groupId is one or more parts joined by ".": each part is a folder of the repository layout
// (https://maven.apache.org/repository/layout.html). The parts and the artifactId hold the characters of ID_REGEX
// of the Maven model validator, [A-Za-z0-9_.-], restricted so no part is "." or "..": a groupId part has no ".",
// and an artifactId does not start with one.
//
// A name prefix keeps the ":" before its "*": "com.acme:*" names every artifact of the group com.acme, and
// "com.acme:billing-*" a part of them. A prefix without ":", such as "com.acme.*", is refused, because the rule sees a
// prefix as a name.
func NormalizeMaven(name string) (string, error) {
	group, artifact, ok := strings.Cut(name, ":")
	if !ok || len(name) > maxMavenName || !mavenArtifact(artifact) {
		return "", errMavenName
	}
	for _, part := range strings.Split(group, ".") {
		if !mavenGroupPart(part) {
			return "", errMavenName
		}
	}
	return name, nil
}

func mavenGroupPart(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !mavenIDByte(s[i]) || s[i] == '.' {
			return false
		}
	}
	return true
}

func mavenArtifact(s string) bool {
	if s == "" || s[0] == '.' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !mavenIDByte(s[i]) {
			return false
		}
	}
	return true
}

func mavenIDByte(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '.' || c == '-' || c == '_'
}
