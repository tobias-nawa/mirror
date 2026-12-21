// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package certs

import (
	"fmt"
	"path/filepath"
	"time"
)

const (
	// lockFileName is held while a start loads or creates the CA, so two starts never create two CAs.
	lockFileName = "ca.lock"
	lockPoll     = 20 * time.Millisecond
)

// lockWait bounds the wait for the lock. Creating a CA takes milliseconds; a start that waits this long finds another
// start stuck, not busy. A variable, so a test need not wait that long.
var lockWait = 10 * time.Second

// lockDir takes the exclusive lock on the CA folder and returns the function that releases it. The lock file stays
// in the folder: removing it would let a third start lock a new file while the second still holds the old one.
func lockDir(dir string) (func(), error) {
	path := filepath.Join(dir, lockFileName)
	deadline := time.Now().Add(lockWait)
	for {
		f, err := tryLock(path)
		if err != nil {
			return nil, fileError(lockFileName, err)
		}
		if f != nil {
			return func() { _ = f.Close() }, nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("certs: %s: another start of mirror has held the CA folder for %v; "+
				"stop it and start again", lockFileName, lockWait)
		}
		time.Sleep(lockPoll)
	}
}
