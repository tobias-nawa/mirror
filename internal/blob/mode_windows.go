// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build windows

package blob

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// links returns the number of names of an open file
// (https://learn.microsoft.com/en-us/windows/win32/api/fileapi/ns-fileapi-by_handle_file_information). The handle
// comes from os.Root.Open, which asks for FILE_GENERIC_READ and so for the read of the attributes that the call needs.
func links(f *os.File) (uint64, error) {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info); err != nil {
		return 0, fmt.Errorf("read the link count: %w", err)
	}
	return uint64(info.NumberOfLinks), nil
}

// syncDir does nothing here: Windows cannot sync a folder handle. A file name under blobs/ is the hash of its content,
// and every read checks that hash, so a rename lost in a crash costs one download, never a wrong serve.
func syncDir(_ *os.Root, _ string) error {
	return nil
}

// keyOpenFlags is empty here: Windows has no FIFO that an open of a file name waits on.
const keyOpenFlags = 0
