// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build !unix

package releasefiles

// openFlags are empty where the system has no O_NOFOLLOW: Folder.Open compares the opened file with the one that
// Lstat found instead.
const openFlags = 0
