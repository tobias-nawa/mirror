// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build windows

package store

import "io/fs"

// checkKeyFileRights accepts every key file on Windows. The file mode there shows only the read-only flag, and who
// can read the file is in its access control list (decision 0025).
// TODO(#121): read the access control list and refuse a key file that other users can read.
func checkKeyFileRights(string, fs.FileInfo) error {
	return nil
}
