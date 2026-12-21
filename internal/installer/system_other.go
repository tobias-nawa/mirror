// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build !windows

package installer

import (
	"os"
)

// systemPaths reads the home folder and the user id for a user service. A system service needs neither, so a missing
// home folder is an error of the user service only, which NewLayout reports.
func systemPaths() (SystemPaths, error) {
	home, _ := os.UserHomeDir()
	return SystemPaths{Home: home, UID: os.Getuid()}, nil
}

// privileged reports root, which a system service needs.
func privileged() bool {
	return os.Geteuid() == 0
}
