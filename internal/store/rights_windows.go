// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build windows

package store

// openFlags is empty: Windows has no FIFO that an open could wait for.
const openFlags = 0
