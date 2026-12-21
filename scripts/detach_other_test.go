// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build !unix

package scripts

import "os/exec"

// detach does nothing: install.ps1 reads its answer from standard input, which a test never connects to a console.
func detach(*exec.Cmd) {}
