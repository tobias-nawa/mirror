// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build !unix

package blob

import "os"

// checkMode does nothing here: Windows has no mode bits. TODO(#121): read the ACL of the storage folder with
// golang.org/x/sys/windows and refuse one that grants another account access (decision 0025).
func checkMode(_ *os.Root, _ string) error {
	return nil
}

// syncDir does nothing here: Windows cannot sync a folder handle. A file name under blobs/ is the hash of its content,
// and every read checks that hash, so a rename lost in a crash costs one download, never a wrong serve.
func syncDir(_ *os.Root, _ string) error {
	return nil
}
