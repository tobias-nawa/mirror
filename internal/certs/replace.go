// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package certs

import (
	"os"
	"path/filepath"
	"time"

	"github.com/tobias-nawa/mirror/internal/fileperm"
)

// Replace creates a new CA for names in dir, whatever state the old CA is in, and keeps the files of the old CA in a
// new private folder in dir. It returns the new CA and the name of that folder, or "" when dir held no CA file. The
// name constraints of a CA cannot change, so a name outside them needs a new CA, and every client must then trust
// the new ca.crt (decision 0073). It holds the lock on dir, so a start at the same time waits and loads the new CA.
// Replace must not run while mirror serves from dir: the running mirror would keep signing with the old CA.
func Replace(dir string, names []string, opts Options) (*CA, string, error) {
	set, err := parseNames(names)
	if err != nil {
		return nil, "", err
	}
	if err := ensureDir(dir); err != nil {
		return nil, "", err
	}
	unlock, err := lockDir(dir)
	if err != nil {
		return nil, "", err
	}
	defer unlock()
	kept, err := keepOld(dir, opts.clock()())
	if err != nil {
		return nil, "", err
	}
	ca, err := createAndLoad(dir, set, opts)
	return ca, kept, err
}

// keepOld moves the CA files in dir to a new folder old-<time in UTC> in dir. The folder is private like dir: it may
// hold the old key. A move that stops halfway leaves a part of the old files, which the next start refuses and the
// next Replace moves away.
func keepOld(dir string, now time.Time) (string, error) {
	var present []string
	for _, name := range []string{certFileName, issuerFileName, keyFileName} {
		ok, err := exists(filepath.Join(dir, name), name)
		if err != nil {
			return "", err
		}
		if ok {
			present = append(present, name)
		}
	}
	if len(present) == 0 {
		return "", nil
	}
	folder := "old-" + now.UTC().Format("20060102T150405Z")
	if err := fileperm.Mkdir(filepath.Join(dir, folder)); err != nil {
		return "", fileError(folder, err)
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
