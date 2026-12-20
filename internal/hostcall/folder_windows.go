// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build windows

package hostcall

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

// fileDeleteChild is FILE_DELETE_CHILD, which golang.org/x/sys/windows does not name
// (https://learn.microsoft.com/en-us/windows/win32/fileio/file-access-rights-constants): it deletes any entry of a
// folder, also one the account may not open.
const fileDeleteChild = 0x40

// parentRights are the rights on a parent that let an account replace the socket folder: delete an entry, delete or
// rename the parent itself (DELETE), change the access list, or take the folder. GENERIC_ALL holds them all.
const parentRights = fileDeleteChild | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_ALL

// The accounts the rules name.
type accounts struct {
	self, system, admins, installer, service, group *windows.SID
}

// winRule says which accounts may own the socket folder, appear in its access list, and own its parents.
type winRule struct {
	owners               []*windows.SID
	ownerNames, ownerFix string
	// allowed may hold an allow entry of the socket folder, besides its owner.
	allowed []*windows.SID
	// parentOwners may own a parent and hold the rights parentRights on it.
	parentOwners []*windows.SID
}

// CheckServerFolder runs the checks of the start on the socket folder dir and its parents: dir is a folder, not a link
// or a junction, and belongs to the account mirror runs as; its access list names no account but that one, SYSTEM,
// Administrators, and group; every parent up to the drive belongs to SYSTEM, Administrators, TrustedInstaller, or the
// account mirror runs as, and no other account may delete an entry, change the access list, or take it.
func CheckServerFolder(dir, group string) error {
	a, err := lookupAccounts(group, "")
	if err != nil {
		return err
	}
	_, err = checkTree(dir, winRule{
		owners:       []*windows.SID{a.self},
		allowed:      present(a.self, a.system, a.admins, a.group),
		parentOwners: present(a.system, a.admins, a.installer, a.self),
	})
	return err
}

// lookupAccounts resolves the accounts of the rules. The service account and TrustedInstaller stay nil when Windows
// does not know them, as on a host where no service of that name is installed: then no folder can trust them.
func lookupAccounts(group, service string) (accounts, error) {
	var a accounts
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return a, fmt.Errorf("cannot read the account mirror runs as: %w", err)
	}
	if a.self, err = user.User.Sid.Copy(); err != nil {
		return a, err
	}
	if a.system, err = windows.CreateWellKnownSid(windows.WinLocalSystemSid); err != nil {
		return a, err
	}
	if a.admins, err = windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid); err != nil {
		return a, err
	}
	a.installer, _, _, _ = windows.LookupSID("", `NT SERVICE\TrustedInstaller`)
	if service != "" {
		a.service, _, _, _ = windows.LookupSID("", `NT SERVICE\`+service)
	}
	if a.group, err = groupSID(group); err != nil {
		return a, err
	}
	return a, nil
}

// groupSID resolves host.group: a SID string such as S-1-5-21-..., or a name that LookupAccountName knows.
func groupSID(group string) (*windows.SID, error) {
	if group == "" {
		return nil, nil
	}
	if strings.HasPrefix(group, "S-") {
		sid, err := windows.StringToSid(group)
		if err != nil {
			return nil, fmt.Errorf("host.group %q is not a SID: %w", group, err)
		}
		return sid, nil
	}
	sid, _, _, err := windows.LookupSID("", group)
	if err != nil {
		return nil, fmt.Errorf("host.group %q: %w", group, err)
	}
	return sid, nil
}

// present returns the accounts that are not nil.
func present(sids ...*windows.SID) []*windows.SID {
	return slices.DeleteFunc(sids, func(s *windows.SID) bool { return s == nil })
}

func contains(list []*windows.SID, sid *windows.SID) bool {
	return slices.ContainsFunc(list, sid.Equals)
}

// checkTree checks dir and every parent and returns the owner of dir.
func checkTree(dir string, r winRule) (*windows.SID, error) {
	info, err := lstat(dir)
	if err != nil {
		return nil, err
	}
	if isLink(info) {
		return nil, linkError(dir, dir)
	}
	if !info.IsDir() {
		return nil, &FolderError{Dir: dir, Reason: dir + " is not a folder", Fix: "Remove it, or set host.socket_dir to a folder."}
	}
	owner, list, err := security(dir)
	if err != nil {
		return nil, &FolderError{Dir: dir, Reason: err.Error(), Fix: fixRights}
	}
	if !contains(r.owners, owner) {
		return nil, r.ownerError(dir, owner)
	}
	for _, e := range list {
		if e.allow && e.mask&^windows.SYNCHRONIZE != 0 && !e.sid.Equals(owner) && !contains(r.allowed, e.sid) {
			return nil, &FolderError{Dir: dir, Reason: fmt.Sprintf("the access list of %s gives rights to %s", dir,
				accountName(e.sid)), Fix: fixRights}
		}
	}
	for _, p := range parents(dir) {
		if err := checkParent(dir, p, r.parentOwners); err != nil {
			return nil, err
		}
	}
	return owner, nil
}

func (r winRule) ownerError(dir string, owner *windows.SID) *FolderError {
	who, fix := r.ownerNames, r.ownerFix
	if who == "" {
		var names []string
		for _, s := range r.owners {
			names = append(names, accountName(s))
		}
		who = quoteList(names)
	}
	if fix == "" {
		fix = "Give the folder to the account of the service, or set host.socket_dir."
	}
	return &FolderError{Dir: dir, Reason: fmt.Sprintf("the socket folder %s belongs to %s, not to %s", dir,
		accountName(owner), who), Fix: fix}
}

func checkParent(dir, p string, trusted []*windows.SID) error {
	info, err := lstat(p)
	if err != nil {
		return err
	}
	if isLink(info) {
		return linkError(dir, p)
	}
	owner, list, err := security(p)
	if err != nil {
		return &FolderError{Dir: dir, Reason: fmt.Sprintf("%s: %v", p, err), Fix: fixRights}
	}
	if !contains(trusted, owner) {
		return &FolderError{Dir: dir, Reason: fmt.Sprintf("%s belongs to %s", p, accountName(owner)), Fix: fixRights}
	}
	for _, e := range list {
		// An entry that only new files and folders inherit gives no right on the parent itself.
		if e.allow && e.flags&windows.INHERIT_ONLY_ACE == 0 && e.mask&parentRights != 0 && !contains(trusted, e.sid) {
			return &FolderError{Dir: dir, Reason: fmt.Sprintf("%s can be changed by %s", p, accountName(e.sid)),
				Fix: fixRights}
		}
	}
	return nil
}

// isLink reports a symbolic link, a junction, or another reparse point. Since Go 1.23 os.Lstat reports a junction as
// ModeIrregular, not ModeSymlink; the attribute catches every other kind.
func isLink(info fs.FileInfo) bool {
	if info.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
		return true
	}
	d, ok := info.Sys().(*syscall.Win32FileAttributeData)
	return !ok || d.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}

// ace is one entry of an access list.
type ace struct {
	sid   *windows.SID
	mask  windows.ACCESS_MASK
	flags uint8
	allow bool
}

// security reads the owner and the access list of a file or folder.
func security(path string) (*windows.SID, []ace, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot read the owner and the access list: %w", err)
	}
	return parseSecurity(sd)
}

// parseSecurity returns the owner and the entries of a security descriptor. A missing access list gives every
// account full access (https://learn.microsoft.com/en-us/windows/win32/secauthz/null-dacls-and-empty-dacls) and is
// refused.
func parseSecurity(sd *windows.SECURITY_DESCRIPTOR) (*windows.SID, []ace, error) {
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return nil, nil, errors.New("cannot read the owner")
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return nil, nil, errors.New("it has no access list, which gives every account full access")
	}
	texts, err := parseDACL(sd.String())
	if err != nil {
		return nil, nil, err
	}
	if len(texts) != int(dacl.AceCount) {
		return nil, nil, errSDDL
	}
	out := make([]ace, 0, len(texts))
	for i, t := range texts {
		var a *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &a); err != nil {
			return nil, nil, fmt.Errorf("cannot read the access list: %w", err)
		}
		sid, err := windows.StringToSid(t.sid)
		if err != nil {
			return nil, nil, errSDDL
		}
		// Every type but a deny entry counts as an allow entry: a type this check does not know must not open the
		// folder.
		deny := a.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE
		if deny != (t.typ == "D") {
			return nil, nil, errSDDL
		}
		out = append(out, ace{sid: sid, mask: a.Mask, flags: a.Header.AceFlags, allow: !deny})
	}
	return owner, out, nil
}

// accountName returns DOMAIN\name of a SID for a message, or the SID.
func accountName(sid *windows.SID) string {
	name, domain, _, err := sid.LookupAccount("")
	if err != nil {
		return sid.String()
	}
	if domain == "" {
		return name
	}
	return domain + `\` + name
}
