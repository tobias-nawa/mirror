// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package fileperm

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// Check refuses a file or a folder that gives any right to the group or to others, and one that belongs to another
// user than the one mirror runs as. Mode 0600 and 0400 pass (concept 03, "Database file"; concept 07, "Secrets"),
// and 0700 for a folder.
func Check(f *os.File) error {
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("cannot read the rights of the file: %w", pathless(err))
	}
	return checkInfo(info)
}

func checkInfo(info fs.FileInfo) error {
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		want := "600"
		if info.IsDir() {
			want = "700"
		}
		return &Error{detail: fmt.Sprintf("mode %04o gives rights to the group or others; run chmod %s on it", perm,
			want)}
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot read the owner of the file")
	}
	if uid := os.Geteuid(); uid < 0 || uint64(st.Uid) != uint64(uid) {
		return &Error{Owner: true, detail: fmt.Sprintf("the file belongs to user %d, not to user %d that mirror "+
			"runs as", st.Uid, uid)}
	}
	return nil
}

// Create creates a new file with mode 0600 for reading and writing. It fails with fs.ErrExist when the name exists,
// also as a link, so it never writes through a link that someone else put there.
func Create(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
}

// Mkdir creates a new folder with mode 0700. It fails with fs.ErrExist when the name exists, also as a link.
func Mkdir(path string) error {
	return os.Mkdir(path, 0o700)
}

// MkdirAll creates the folder path with mode 0700, and every missing parent with the same mode. A folder that exists
// keeps its mode; Check it on an open handle.
func MkdirAll(path string) error {
	return os.MkdirAll(path, 0o700)
}

// CheckDir runs Check on an open folder. Linux and macOS give a new file the mode that its creator asks for, not
// rights from the folder, so the check of the folder mode is enough.
func CheckDir(f *os.File) error {
	return Check(f)
}
