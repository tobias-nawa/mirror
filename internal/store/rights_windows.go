// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build windows

package store

import (
	"errors"
	"fmt"
	"io/fs"
)

// openFlags is empty: Windows has no FIFO that an open could wait for.
const openFlags = 0

// checkRights refuses every file on Windows. The file mode there shows only the read-only flag, and who can read
// the file is in its access control list (decision 0025). Until mirror reads that list, the check fails closed.
// TODO(#121): read the access control list and accept a file that only the service user can read or change.
func checkRights(what, name string, _ fs.FileInfo) error {
	return fmt.Errorf("%s %s: mirror cannot check yet who can read a file on Windows, see issue #121: %w",
		what, name, errors.ErrUnsupported)
}
