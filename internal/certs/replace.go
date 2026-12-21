// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package certs

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/tobias-nawa/mirror/internal/fileperm"
)

// Replace creates a new CA for names in dir, whatever state the old CA is in. It deletes the old key and keeps the
// old certificates in a new folder in dir; it returns the new CA and the name of that folder, or "" when dir held no
// CA certificate. The
// name constraints of a CA cannot change, so a name outside them needs a new CA, and every client must then trust
// the new ca.crt (decision 0073). It returns ErrInUse when a mirror holds dir, as a running one does: it would keep
// signing with the old CA. It holds the lock while it works, so a start at the same time waits and loads the new CA.
func Replace(dir string, names []string, opts Options) (*CA, string, error) {
	set, err := parseNames(names)
	if err != nil {
		return nil, "", err
	}
	if err := ensureDir(dir); err != nil {
		return nil, "", err
	}
	unlock, err := lockDir(dir, 0)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = unlock() }()
	kept, err := keepOld(dir, opts.clock()())
	if err != nil {
		return nil, "", err
	}
	ca, err := createAndLoad(dir, set, opts)
	return ca, kept, err
}

// keepOld deletes the old CA key in dir and moves the old certificates to a new folder old-<time in UTC> in dir.
// Clients may still trust the old ca.crt, so it stays at hand until each trusts the new one; the key of a CA that
// is no longer used has no use left, and a copy would only wait to be stolen. A step that fails leaves a part of the
// old files, which the next start refuses and the next Replace clears.
func keepOld(dir string, now time.Time) (string, error) {
	if err := os.Remove(filepath.Join(dir, keyFileName)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", fileError(keyFileName, err)
	}
	var present []string
	for _, name := range []string{certFileName, issuerFileName} {
		ok, err := exists(filepath.Join(dir, name), name)
		if err != nil {
			return "", err
		}
		if ok {
			present = append(present, name)
		}
	}
	folder := ""
	if len(present) > 0 {
		folder = "old-" + now.UTC().Format("20060102T150405Z")
		if err := fileperm.Mkdir(filepath.Join(dir, folder)); err != nil {
			return "", fileError(folder, err)
		}
	}
	for _, name := range present {
		if err := os.Rename(filepath.Join(dir, name), filepath.Join(dir, folder, name)); err != nil {
			return "", fileError(name, err)
		}
	}
	if err := syncDir(dir); err != nil {
		return "", fileError("CA folder", err)
	}
	return folder, nil
}
