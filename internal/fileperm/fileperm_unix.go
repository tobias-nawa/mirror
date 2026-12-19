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

// Check refuses a file that gives any right to the group or to others, and a file that belongs to another user than
// the one mirror runs as. Mode 0600 and 0400 pass (concept 03, "Database file"; concept 07, "Secrets").
func Check(f *os.File) error {
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("cannot read the rights of the file: %w", pathless(err))
	}
	return checkInfo(info)
}

func checkInfo(info fs.FileInfo) error {
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return &Error{detail: fmt.Sprintf("mode %04o gives rights to the group or others; run chmod 600 on it", perm)}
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
