// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build windows

package fileperm

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/windows"
)

// protectedDirDACL is the access list of a folder that Mkdir makes: protectedDACL, with every entry inherited by the
// files ("OI") and the folders ("CI") below. A file that is created in the folder without a security descriptor of
// its own, such as a journal file of SQLite or a file that os.Root creates, gets the inheritable entries of its
// folder (https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew, "lpSecurityAttributes";
// https://learn.microsoft.com/en-us/windows/win32/secauthz/ace-inheritance), so it is open to the same three
// accounts only.
const protectedDirDACL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;%s)"

// Mkdir creates a new folder with the access list protectedDirDACL, set by the call that creates the folder
// (https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createdirectoryw). It fails with
// fs.ErrExist when the name exists, also as a link, so it never creates a folder at the target of a link.
func Mkdir(path string) error {
	sa, err := attributes(protectedDirDACL)
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return &fs.PathError{Op: "mkdir", Path: path, Err: err}
	}
	if err := windows.CreateDirectory(name, sa); err != nil {
		return &fs.PathError{Op: "mkdir", Path: path, Err: err}
	}
	return nil
}

// MkdirAll creates the folder path, and every missing parent, with Mkdir. A folder that exists keeps its access list;
// Check it on an open handle. It follows os.MkdirAll: a folder that another process creates meanwhile is fine, and a
// file at the path or at a parent is an error.
func MkdirAll(path string) error {
	path = filepath.Clean(path)
	if info, err := os.Stat(path); err == nil {
		if info.IsDir() {
			return nil
		}
		return &fs.PathError{Op: "mkdir", Path: path, Err: syscall.ENOTDIR}
	}
	// filepath.Dir returns the path itself for the root of a volume, which exists or cannot be created.
	if parent := filepath.Dir(path); parent != path {
		if err := MkdirAll(parent); err != nil {
			return err
		}
	}
	err := Mkdir(path)
	if err != nil {
		if info, lerr := os.Lstat(path); lerr == nil && info.IsDir() {
			return nil
		}
	}
	return err
}
