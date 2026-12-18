// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import "io/fs"

// privateMode accepts every file on Windows for now. The mode bits that Go reports there do not say who can read a
// file; the access control list does (decision 0025).
// TODO(#121): read the access control list and refuse a file that other users can read.
func privateMode(_ string, _ fs.FileInfo) string {
	return ""
}
