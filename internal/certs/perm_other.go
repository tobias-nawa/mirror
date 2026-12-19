// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build !unix

package certs

import "io/fs"

// Windows keeps the rights on a file in an access control list, and the mode bits only say whether a file is read
// only. The standard library cannot read the list, so the CA key and folder are not checked here yet.

// TODO(#121): check the access control list of the CA key with golang.org/x/sys/windows (decision 0025).
func checkPrivate(string, fs.FileInfo) error { return nil }

// TODO(#121): check the access control list of the CA folder with golang.org/x/sys/windows (decision 0025).
func checkDirMode(fs.FileInfo) error { return nil }

// syncDir does nothing: Go opens a folder read only on Windows, and FlushFileBuffers needs write access.
func syncDir(string) error { return nil }
