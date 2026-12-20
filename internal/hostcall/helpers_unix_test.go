// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package hostcall

import (
	"os"
	"testing"
)

// mkPrivate creates a folder that only this account can open. extra is not used on Linux and macOS.
func mkPrivate(_ *testing.T, dir, _ string) error { return os.Mkdir(dir, 0o700) }
