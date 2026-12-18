// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build !unix && !windows

package config

import "io/fs"

const openFlags = 0

// privateMode refuses every private file on a system that has neither Unix file modes nor Windows access lists:
// mirror cannot tell who can read it.
func privateMode(_ fs.FileInfo) string {
	return "file rights cannot be checked on this system."
}
