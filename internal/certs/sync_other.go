// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build !unix

package certs

// syncDir does nothing: Go opens a folder read only on Windows, and FlushFileBuffers needs write access.
func syncDir(string) error { return nil }
