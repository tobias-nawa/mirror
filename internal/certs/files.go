// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package certs

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/tobias-nawa/mirror/internal/fileperm"
)

// maxFileSize bounds a read of a CA file. The files mirror writes are under 1 KiB; the bound stops a wrong file,
// such as a log or a disk image, from being read whole into memory.
const maxFileSize = 64 << 10

// fileError wraps err for the file name. A path error is unwrapped, so the message has the file name and not the
// full path of the CA folder.
func fileError(name string, err error) error {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		err = pathErr.Err
	}
	var linkErr *os.LinkError
	if errors.As(err, &linkErr) {
		err = linkErr.Err
	}
	return fmt.Errorf("certs: %s: %w", name, err)
}

// ensureDir creates dir and its missing parents, private, when it is missing, then checks it.
func ensureDir(dir string) error {
	if err := fileperm.MkdirAll(dir); err != nil {
		return fileError("CA folder", err)
	}
	return checkDirAt(dir)
}

// checkDirAt checks the CA folder itself; a link is refused, as for the files in it. Only the user mirror runs as may
// open the folder: write access would let another account replace the files.
func checkDirAt(dir string) error {
	info, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: the folder does not exist", ErrNotFound)
	}
	if err != nil {
		return fileError("CA folder", err)
	}
	if !info.IsDir() {
		return errors.New("certs: the CA folder is not a folder; give the path of a folder, not of a file or a link")
	}
	d, err := os.Open(dir)
	if err != nil {
		return fileError("CA folder", err)
	}
	defer func() { _ = d.Close() }()
	return checkOpened(d, info, "CA folder", true)
}

// checkOpened checks that the open file f is the file that Lstat saw (before), not one that replaced it in between,
// and with private set that only the user mirror runs as can open it: whoever reads the CA key can pose as mirror,
// or as any other server, to every client that trusts the CA.
func checkOpened(f *os.File, before fs.FileInfo, name string, private bool) error {
	after, err := f.Stat()
	if err != nil {
		return fileError(name, err)
	}
	if !os.SameFile(before, after) {
		return fmt.Errorf("certs: %s: the file changed while it was read; start again", name)
	}
	if !private {
		return nil
	}
	if err := fileperm.Check(f); err != nil {
		return fmt.Errorf("certs: %s: %w", name, err)
	}
	return nil
}

// exists reports whether name exists, without following a link.
func exists(path, name string) (bool, error) {
	_, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fileError(name, err)
	}
	return true, nil
}

// readFile reads a regular file of at most maxFileSize bytes. A link is refused, so the CA files cannot point
// elsewhere. With private set, the file must be readable by the user mirror runs as only.
func readFile(path, name string, private bool) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, fileError(name, err)
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("certs: %s: not a regular file; replace the link or special file with the file itself",
			name)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fileError(name, err)
	}
	defer func() { _ = f.Close() }()
	if err := checkOpened(f, before, name, private); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return nil, fileError(name, err)
	}
	if len(data) > maxFileSize {
		return nil, fmt.Errorf("certs: %s: larger than %d bytes, so not a file that mirror wrote", name, maxFileSize)
	}
	return data, nil
}

// writeNew writes data to dir/name through a temporary file in the same folder, so a reader sees no file or the
// whole file, never a part. It never replaces a file: a hard link fails when the name exists, where a rename would
// silently replace a CA that another start already uses. The temporary file is private from its creation: mode 0600
// until writeSync sets perm, or on Windows an access list for the user mirror runs as, SYSTEM, and Administrators,
// which the hard link shares.
func writeNew(dir, name string, data []byte, perm fs.FileMode) error {
	tmp := filepath.Join(dir, "."+name+".tmp-"+rand.Text())
	f, err := fileperm.Create(tmp)
	if err != nil {
		return fileError(name, err)
	}
	defer func() { _ = os.Remove(tmp) }()
	if err := writeSync(f, data, perm); err != nil {
		return fileError(name, err)
	}
	if err := os.Link(tmp, filepath.Join(dir, name)); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("certs: %s exists already, so another start created a CA at the same time; "+
				"start again to load it", name)
		}
		return fileError(name, err)
	}
	if err := syncDir(dir); err != nil {
		return fileError("CA folder", err)
	}
	return nil
}

// writeSync sets the mode, writes, flushes to disk, and closes f.
func writeSync(f *os.File, data []byte, perm fs.FileMode) error {
	err := f.Chmod(perm)
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}
