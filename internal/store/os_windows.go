// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build windows

package store

// The parts of the store that differ between Unix and Windows.

// syncDir does nothing on Windows. os.Open gives a read-only handle to a folder, and FlushFileBuffers needs one with
// write access (https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-flushfilebuffers).
func syncDir(string) error { return nil }

// openFlags is empty: Windows has no FIFO that an open could wait for.
const openFlags = 0
