// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package scripts

import (
	"os/exec"
	"syscall"
)

// detach starts the script in a session of its own, without a controlling terminal, so a question of the script
// fails as it does in an unattended run instead of waiting on the terminal of the person who runs the tests.
func detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}
