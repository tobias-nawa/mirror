// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd || windows)

package certs

import (
	"errors"
	"os"
)

// tryLock fails closed: mirror runs on Linux, macOS, and Windows, and a system without a known lock could create
// two CAs.
func tryLock(string) (*os.File, error) {
	return nil, errors.New("this system has no file lock that mirror uses")
}
