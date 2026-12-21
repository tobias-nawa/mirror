// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package installer

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// ids resolves the owner and the group of a step to numbers. An empty name keeps the id of the installer: -1 for
// os.Chown.
func (h *OSHost) ids(s Step) (uid, gid int, err error) {
	uid, gid = -1, -1
	if s.Owner != "" {
		u, err := h.lookupUser(s.Owner)
		if err != nil {
			return 0, 0, fmt.Errorf("user %s: %w", s.Owner, err)
		}
		if uid, err = strconv.Atoi(u.Uid); err != nil {
			return 0, 0, fmt.Errorf("user %s: %w", s.Owner, err)
		}
	}
	if s.Group != "" {
		g, err := h.lookupGroup(s.Group)
		if err != nil {
			return 0, 0, fmt.Errorf("group %s: %w", s.Group, err)
		}
		if gid, err = strconv.Atoi(g.Gid); err != nil {
			return 0, 0, fmt.Errorf("group %s: %w", s.Group, err)
		}
	}
	return uid, gid, nil
}

// secure sets the owner and then the mode of an open file. The mode comes last, because a change of the owner
// clears the set-user-id bits on Linux (chown(2)); the umask does not apply to Chmod.
func (h *OSHost) secure(f *os.File, s Step) error {
	uid, gid, err := h.ids(s)
	if err != nil {
		return err
	}
	if uid != -1 || gid != -1 {
		if err := f.Chown(uid, gid); err != nil {
			return err
		}
	}
	return f.Chmod(s.Mode)
}

// MakeDir implements Host: the folder and its missing parents; the parents get the mode of the folder.
func (h *OSHost) MakeDir(s Step) error {
	p := h.real(s.Path)
	// The accounts resolve first, so a step with an unknown account creates nothing.
	if _, _, err := h.ids(s); err != nil {
		return err
	}
	if err := os.MkdirAll(p, s.Mode); err != nil {
		return err
	}
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	return errors.Join(h.secure(f, s), f.Close())
}

// WriteFile implements Host. O_EXCL refuses a name that exists, also as a link, so the file is never written
// through a link that another account put there.
func (h *OSHost) WriteFile(s Step) (err error) {
	p := h.real(s.Path)
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(s.Data)
	if err == nil {
		err = h.secure(f, s)
	}
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return errors.Join(err, os.Remove(p))
	}
	return nil
}

// CreateKey implements Host: NewKey writes the key with mode 0600 for the installer, and the owner then becomes the
// service account.
func (h *OSHost) CreateKey(s Step) error {
	p := h.real(s.Path)
	if err := h.newKey(s)(p); err != nil {
		return err
	}
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	return errors.Join(h.secure(f, s), f.Close())
}

// CopyBinary implements Host.
func (h *OSHost) CopyBinary(s Step) error {
	return h.copyFile(s.Src, s.Path, func(f *os.File) error { return h.secure(f, s) })
}

// FindTool implements Host: the program must belong to root and be writable by nobody else, so the installer
// never runs a program that another account could have replaced.
func (h *OSHost) FindTool(candidates ...string) (string, error) {
	for _, c := range candidates {
		info, err := os.Stat(h.real(c))
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
			continue
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if ok && int64(st.Uid) == int64(h.RootUID) && info.Mode().Perm()&0o022 == 0 {
			return c, nil
		}
	}
	return "", fmt.Errorf("none of %s is a program that belongs to root; install it with the package manager "+
		"of the system", strings.Join(candidates, ", "))
}

// CheckExisting implements Host: a folder or a file in place must not be a link, must belong to root, the account
// of the installer, or the service account, and no group or other account may write it. A key must belong to the
// account of its step and have its mode, so no other account read it.
func (h *OSHost) CheckExisting(s Step) error {
	info, err := os.Lstat(h.real(s.Path))
	if err != nil {
		return err
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return errors.New("it is a symbolic link")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("mode %04o lets the group or others write it", uint32(info.Mode().Perm()))
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot read its owner")
	}
	uid, _, err := h.ids(Step{Owner: s.Owner})
	if err != nil {
		return err
	}
	if uid == -1 {
		uid = os.Getuid()
	}
	owner := int64(st.Uid)
	if s.Kind == CreateKey {
		return checkKey(info, owner, int64(uid), s.Mode)
	}
	if owner != int64(h.RootUID) && owner != int64(os.Getuid()) && owner != int64(uid) {
		return fmt.Errorf("it belongs to user %d", st.Uid)
	}
	return nil
}

// checkKey refuses a key that is not whole, that another account than the one of its step owns, or whose mode
// differs from the mode of its step.
func checkKey(info fs.FileInfo, owner, want int64, mode fs.FileMode) error {
	if err := checkKeyFile(info.Mode(), info.Size()); err != nil {
		return err
	}
	if owner != want {
		return fmt.Errorf("it belongs to user %d, not to user %d", owner, want)
	}
	if info.Mode().Perm() != mode {
		return fmt.Errorf("it has mode %04o, not %04o", uint32(info.Mode().Perm()), uint32(mode))
	}
	return nil
}

// maxPasswd bounds the read of /etc/passwd.
const maxPasswd = 4 << 20

// UserInfo implements Host from /etc/passwd (passwd(5)). An account that only a network directory knows is not a
// local system account, so it is not found.
func (h *OSHost) UserInfo(name string) (UserInfo, error) {
	data, err := h.ReadFile("/etc/passwd", maxPasswd)
	if err != nil {
		return UserInfo{}, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Split(line, ":")
		if len(f) != 7 || f[0] != name {
			continue
		}
		uid, err := strconv.Atoi(f[2])
		if err != nil {
			return UserInfo{}, fmt.Errorf("the id of %s in /etc/passwd is not a number", name)
		}
		return UserInfo{UID: uid, Shell: f[6]}, nil
	}
	return UserInfo{}, fmt.Errorf("%s is not in /etc/passwd", name)
}

// ServiceConfig implements Host: only Windows registers a service.
func (h *OSHost) ServiceConfig(string) (*ServiceConfig, error) { return nil, nil }

// Service implements Host: only Windows has a service manager the installer calls itself.
func (h *OSHost) Service(Step) error { return errors.ErrUnsupported }
