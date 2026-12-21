// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package certs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const (
	// lockFileName is held by every mirror that uses the CA folder, for its whole run (Open), and while LoadOrCreate
	// or Replace works on the folder. Two starts never create two CAs, and Replace never runs under a mirror that
	// signs with the old CA.
	lockFileName = "ca.lock"
	lockPoll     = 20 * time.Millisecond
)

// lockWait bounds the wait of a start for the lock. Creating a CA takes milliseconds; a start that waits this long
// finds another mirror running on the folder, or a start stuck, not busy. A variable, so a test need not wait that
// long.
var lockWait = 10 * time.Second

// ErrInUse is returned by Replace and CheckFree when a mirror holds the CA folder: it runs, or it is starting.
var ErrInUse = errors.New("certs: a mirror that runs or starts holds the CA folder")

// lockDir takes the exclusive lock on the CA folder and returns the function that releases it. It waits up to wait
// for a lock that another holds, and returns ErrInUse when wait is zero. The lock file stays in the folder: removing
// it would let a third start lock a new file while the second still holds the old one.
func lockDir(dir string, wait time.Duration) (func() error, error) {
	path := filepath.Join(dir, lockFileName)
	deadline := time.Now().Add(wait)
	for {
		f, err := tryLock(path)
		if err != nil {
			return nil, fileError(lockFileName, err)
		}
		if f != nil {
			return f.Close, nil
		}
		if wait == 0 {
			return nil, ErrInUse
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("certs: %s: another mirror has held the CA folder for %v: it runs, or its start "+
				"is stuck; stop it, or give each mirror its own tls.ca_dir", lockFileName, wait)
		}
		time.Sleep(lockPoll)
	}
}

// CheckFree returns ErrInUse when a mirror holds the CA folder dir, and nil when none does or dir does not exist. It
// takes the lock and releases it at once, so the answer can change right after: Replace checks again.
func CheckFree(dir string) error {
	info, err := os.Stat(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		return fileError("CA folder", err)
	case !info.IsDir():
		return errors.New("certs: CA folder: the path is not a folder; set tls.ca_dir to a folder")
	}
	unlock, err := lockDir(dir, 0)
	if err != nil {
		return err
	}
	return unlock()
}
