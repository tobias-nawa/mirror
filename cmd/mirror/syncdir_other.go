// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build !unix

package main

// syncFolder does nothing on Windows. os.Open gives a read-only handle to a folder, and FlushFileBuffers needs one
// with write access (https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-flushfilebuffers).
func syncFolder(string) error { return nil }
