// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package certs

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// groupOther is the part of a file mode that gives rights to the group and to others.
const groupOther fs.FileMode = 0o077

// checkPrivate fails when the CA key is open to anyone but the user mirror runs as: whoever reads the key can pose
// as mirror, or as any other server, to every client that trusts the CA.
func checkPrivate(name string, info fs.FileInfo) error {
	if perm := info.Mode().Perm(); perm&groupOther != 0 {
		return fmt.Errorf("certs: %s: mode %04o gives rights to group or others; set the mode to 0600 and start again",
			name, perm)
	}
	return checkOwner(name, info)
}

// checkDirMode fails when the CA folder is open to anyone but the user mirror runs as. Write access would let
// another user replace the files; the configuration reference asks for a folder that only the service user reads.
func checkDirMode(info fs.FileInfo) error {
	if perm := info.Mode().Perm(); perm&groupOther != 0 {
		return fmt.Errorf("certs: CA folder: mode %04o gives rights to group or others; "+
			"set the mode to 0700 and start again", perm)
	}
	return checkOwner("CA folder", info)
}

// checkOwner fails when another user owns the file: the owner can change its mode at any time.
func checkOwner(name string, info fs.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("certs: %s: cannot read the owner of the file", name)
	}
	if uid := os.Geteuid(); int64(st.Uid) != int64(uid) {
		return fmt.Errorf("certs: %s: owned by user id %d, but mirror runs as user id %d; "+
			"give the file to the user that runs mirror", name, st.Uid, uid)
	}
	return nil
}

// syncDir flushes the folder entry of a renamed file to disk, so the new name survives a crash.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if closeErr := d.Close(); err == nil {
		err = closeErr
	}
	return err
}
