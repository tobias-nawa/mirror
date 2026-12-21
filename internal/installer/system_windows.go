// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package installer

import (
	"golang.org/x/sys/windows"
)

// systemPaths reads the known folders of Windows from the system, not from the environment, which the caller sets.
func systemPaths() (SystemPaths, error) {
	var p SystemPaths
	var err error
	if p.ProgramFiles, err = windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0); err != nil {
		return p, err
	}
	if p.ProgramData, err = windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0); err != nil {
		return p, err
	}
	p.SystemDir, err = windows.GetSystemDirectory()
	return p, err
}

// privileged reports an elevated token: only an elevated administrator may register a service.
func privileged() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}
