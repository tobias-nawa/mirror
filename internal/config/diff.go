// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// Change is one key whose value differs between two settings, with both values as `mirror config show` prints
// them. A value is never a secret: a secret reference prints as the reference.
type Change struct {
	Key string
	Old string
	New string
	// Restart is true for a key of the class restart: a running mirror does not change it
	// (docs/use/config-reference.md, How a change takes effect).
	Restart bool
}

// restartKeys are the keys of the class restart. The storage folder, the database, the CA, and the local socket are
// opened once, at the start; every other key changes with a reload.
var restartKeys = map[string]bool{
	"storage.dir":       true,
	"database.path":     true,
	"database.key_file": true,
	"tls.ca_dir":        true,
	"host.socket_dir":   true,
	"host.group":        true,
	"host.service":      true,
}

// maxChangeValue bounds a value in a Change. A list of names on one line can hold most of a config file of
// MaxFileSize; the audit log entry of a reload and the answer to the command must stay small, so a longer value is
// shown by its size and the start of its SHA-256 hash, which still tells two values apart.
const maxChangeValue = 1024

// Diff returns every key whose value differs from old to next: first in the order of next, then the keys that only
// old has. A key that one side does not have counts as "not set" there.
func Diff(old, next *Settings) []Change {
	before := map[string]string{}
	oldLines := old.Lines()
	for _, l := range oldLines {
		before[l.Key] = l.Value
	}
	var out []Change
	seen := map[string]bool{}
	for _, l := range next.Lines() {
		seen[l.Key] = true
		prev, ok := before[l.Key]
		if !ok {
			prev = valueNotSet
		}
		if prev != l.Value {
			out = append(out, change(l.Key, prev, l.Value))
		}
	}
	for _, l := range oldLines {
		if !seen[l.Key] && l.Value != valueNotSet {
			out = append(out, change(l.Key, l.Value, valueNotSet))
		}
	}
	return out
}

func change(key, old, next string) Change {
	return Change{Key: key, Old: shortValue(old), New: shortValue(next), Restart: restartKeys[key]}
}

// shortValue returns v, or for a value over maxChangeValue bytes its size and the start of its hash.
func shortValue(v string) string {
	if len(v) <= maxChangeValue {
		return v
	}
	sum := sha256.Sum256([]byte(v))
	return fmt.Sprintf("(%d bytes, sha256 %s)", len(v), hex.EncodeToString(sum[:8]))
}
