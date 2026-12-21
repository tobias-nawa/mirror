// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package release

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"time"
)

// CheckFile reads a downloaded file of the manifest and checks its size and its SHA-256. It reads at most one byte
// more than the size the manifest gives.
func CheckFile(m Manifest, name string, r io.Reader) error {
	f, ok := m.File(name)
	if !ok {
		return fmt.Errorf("the release manifest lists no file %s", printable(name))
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(r, f.Size+1))
	if err != nil {
		return fmt.Errorf("%s: %w", f.Name, err)
	}
	if n > f.Size {
		return fmt.Errorf("%s has more than the %d bytes of the release manifest", f.Name, f.Size)
	}
	if n < f.Size {
		return fmt.Errorf("%s has %d bytes, but the release manifest says %d", f.Name, n, f.Size)
	}
	if !bytes.Equal(h.Sum(nil), f.SHA256[:]) {
		return fmt.Errorf("the SHA-256 of %s differs from the release manifest", f.Name)
	}
	return nil
}

// Newer reports whether the manifest is for a newer version than the running one.
func Newer(m Manifest, running string) (bool, error) {
	c, err := CompareVersions(m.Version, running)
	return c > 0, err
}

// Offered returns the time from which a release is offered: its release date plus the cooldown, the global
// policy.cooldown (decision 0005).
func Offered(m Manifest, cooldown time.Duration) time.Time {
	return m.Published.Add(cooldown)
}

// errSchema is a release whose database schema is older than the one in use.
var errSchema = errors.New("the release reads an older database schema")

// CheckSchema refuses a release that cannot read the database in use: migrations go only forward (decision 0030).
// With restore set, the person named a backup that the release reads, and the way back restores it.
func CheckSchema(m Manifest, current uint64, restore bool) error {
	if m.Schema < current && !restore {
		return fmt.Errorf("%w: %s reads schema %d, and the database has %d. Name a backup with --restore",
			errSchema, m.Version, m.Schema, current)
	}
	return nil
}
