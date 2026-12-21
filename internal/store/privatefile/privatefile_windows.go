// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build windows

package privatefile

// The parts that differ between Unix and Windows.

// SyncDir does nothing on Windows. os.Open gives a read-only handle to a folder, and FlushFileBuffers needs one with
// write access (https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-flushfilebuffers).
func SyncDir(string) error { return nil }

// openFlags is empty: Windows has no FIFO that an open could wait for.
const openFlags = 0
