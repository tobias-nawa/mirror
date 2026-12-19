// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build !unix && !windows

package config

const openFlags = 0

// The findings for a private file. fileperm refuses every private file on a system that has neither Unix file modes
// nor Windows access lists: mirror cannot tell who can read it.
const (
	msgOpen      = "others have access to the file."
	msgOwner     = "the file belongs to another user."
	msgUnchecked = "file rights cannot be checked on this system."
)
