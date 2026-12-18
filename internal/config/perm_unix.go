// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build !windows

package config

import "io/fs"

// privateMode refuses a file that the group or others can read or write: only the service user may hold a secret
// or a private key (docs/concepts/07-configuration.md, Secrets).
func privateMode(_ string, info fs.FileInfo) string {
	if info.Mode().Perm()&0o077 != 0 {
		return "the group or others have access to the file. Run chmod 600 on it."
	}
	return ""
}
