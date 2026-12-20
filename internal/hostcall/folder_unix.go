// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build unix

package hostcall

import (
	"fmt"
	"io/fs"
	"math"
	"os"
	"os/user"
	"slices"
	"strconv"
	"syscall"
)

// rootUID is the user id of root, which may own every folder of the path.
const rootUID = 0

// unixRule says which accounts may own the socket folder and its parents.
type unixRule struct {
	// owners may own the socket folder; nil accepts any owner, who then counts as the service user.
	owners []uint32
	// parentOwners may own a parent besides root and the owner of the socket folder.
	parentOwners []uint32
	// mode checks the rights of the folder itself: no write for the group, nothing for others, and, with gid -1,
	// nothing for the group. The server sets the mode itself, so only the client checks it.
	mode bool
	gid  int64
	// ownerNames and ownerFix replace the names of owners and the advice in the refusal of an owner.
	ownerNames, ownerFix string
}

// owned is the owner of a file and its rights.
type owned struct {
	uid, gid uint32
	perm     fs.FileMode
}

func ownerOf(info fs.FileInfo) (owned, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return owned{}, false
	}
	return owned{uid: st.Uid, gid: st.Gid, perm: info.Mode().Perm()}, true
}

// CheckServerFolder runs the checks of the start on the socket folder dir and its parents: dir is a folder, not a
// link, and belongs to the account mirror runs as; every parent up to / belongs to root or that account and cannot
// be written by the group or others; no part of the path is a symbolic link. group is not used on Linux and macOS:
// the server sets the group and the mode of dir after this check.
func CheckServerFolder(dir, _ string) error {
	uid, err := euid()
	if err != nil {
		return err
	}
	_, err = checkTree(dir, unixRule{owners: []uint32{uid}, gid: -1})
	return err
}

func euid() (uint32, error) {
	id := os.Geteuid()
	if id < 0 || uint64(id) > math.MaxUint32 {
		return 0, fmt.Errorf("cannot read the user id mirror runs as")
	}
	return uint32(id), nil
}

// checkTree checks dir and every parent and returns the owner of dir.
func checkTree(dir string, r unixRule) (uint32, error) {
	info, err := lstat(dir)
	if err != nil {
		return 0, err
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return 0, linkError(dir, dir)
	}
	if !info.IsDir() {
		return 0, &FolderError{Dir: dir, Reason: dir + " is not a folder", Fix: "Remove it, or set host.socket_dir to a folder."}
	}
	o, ok := ownerOf(info)
	if !ok {
		return 0, &FolderError{Dir: dir, Reason: "cannot read the owner of " + dir, Fix: fixRights}
	}
	if r.owners != nil && !slices.Contains(r.owners, o.uid) {
		return 0, r.ownerError(dir, o.uid)
	}
	if err := r.checkMode(dir, o); err != nil {
		return 0, err
	}
	trusted := append([]uint32{rootUID, o.uid}, r.parentOwners...)
	for _, p := range parents(dir) {
		if err := checkParent(dir, p, trusted); err != nil {
			return 0, err
		}
	}
	return o.uid, nil
}

func (r unixRule) ownerError(dir string, uid uint32) *FolderError {
	who, fix := r.ownerNames, r.ownerFix
	if who == "" {
		who = quoteList(names(r.owners))
	}
	if fix == "" {
		fix = "Give the folder to the account mirror runs as, or set host.socket_dir."
	}
	return &FolderError{Dir: dir, Reason: fmt.Sprintf("the socket folder %s belongs to %s, not to %s", dir,
		userName(uid), who), Fix: fix}
}

func (r unixRule) checkMode(dir string, o owned) error {
	if !r.mode {
		return nil
	}
	switch {
	case o.perm&0o027 != 0 || (r.gid < 0 && o.perm&0o070 != 0):
		want := "0700"
		if r.gid >= 0 {
			want = "0750"
		}
		return &FolderError{Dir: dir, Reason: fmt.Sprintf("%s has mode %04o, not %s", dir, o.perm, want), Fix: fixRights}
	case r.gid >= 0 && int64(o.gid) != r.gid:
		return &FolderError{Dir: dir, Reason: fmt.Sprintf("%s belongs to the group %d, not to host.group %d", dir,
			o.gid, r.gid), Fix: fixRights}
	}
	return nil
}

func checkParent(dir, p string, trusted []uint32) error {
	info, err := lstat(p)
	if err != nil {
		return err
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return linkError(dir, p)
	}
	o, ok := ownerOf(info)
	switch {
	case !ok:
		return &FolderError{Dir: dir, Reason: "cannot read the owner of " + p, Fix: fixRights}
	case !slices.Contains(trusted, o.uid):
		return &FolderError{Dir: dir, Reason: fmt.Sprintf("%s belongs to %s, not to %s", p, userName(o.uid),
			quoteList(names(trusted))), Fix: fixRights}
	case o.perm&0o022 != 0:
		return &FolderError{Dir: dir, Reason: p + " can be written by other accounts", Fix: fixRights}
	}
	return nil
}

// userName returns the name of a user id for a message, or the id.
func userName(uid uint32) string {
	id := strconv.FormatUint(uint64(uid), 10)
	if u, err := user.LookupId(id); err == nil && u.Username != "" {
		return u.Username
	}
	return "user " + id
}

func names(uids []uint32) []string {
	var out []string
	for _, id := range uids {
		if n := userName(id); !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// lookupGroup resolves host.group: a number, or a name that user.LookupGroup knows.
func lookupGroup(group string) (int64, error) {
	if group == "" {
		return -1, nil
	}
	if n, err := strconv.ParseUint(group, 10, 32); err == nil {
		return int64(n), nil
	}
	g, err := user.LookupGroup(group)
	if err != nil {
		return -1, fmt.Errorf("host.group %q: %w", group, err)
	}
	n, err := strconv.ParseUint(g.Gid, 10, 32)
	if err != nil {
		return -1, fmt.Errorf("host.group %q has the id %q, not a number", group, g.Gid)
	}
	return int64(n), nil
}
