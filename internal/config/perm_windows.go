// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import "io/fs"

// openFlags is empty: Windows has no FIFO that an open could wait for.
const openFlags = 0

// msgNoACL refuses a private file on Windows. The mode bits that Go reports there do not say who can read a file;
// the access control list does (decision 0025). Until mirror reads it, the check fails closed.
const msgNoACL = "file rights cannot be checked on Windows yet; see issue #121."

// privateMode refuses every private file on Windows.
// TODO(#121): read the access control list and accept a file that only the service user can read.
func privateMode(_ fs.FileInfo) string {
	return msgNoACL
}
