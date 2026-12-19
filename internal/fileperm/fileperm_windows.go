// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build windows

package fileperm

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"reflect"

	"golang.org/x/sys/windows"
)

// The types of a deny entry besides ACCESS_DENIED_ACE_TYPE, which golang.org/x/sys/windows does not name
// (https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-ace_header). A deny entry takes rights away
// and never opens the file.
const (
	accessDeniedObjectACEType         = 0x6
	accessDeniedCallbackACEType       = 0xA
	accessDeniedCallbackObjectACEType = 0xC
)

// harmless is the one right that an allow entry may give another account: SYNCHRONIZE lets a handle wait on the file
// and reads or changes nothing. Every other right counts as access, also execute and read attributes, so the check
// needs no list of which right reads what.
const harmless = windows.SYNCHRONIZE

// fix is the advice that ends every refusal.
const fix = "; give rights only to the account mirror runs as, SYSTEM, and Administrators, with inheritance off"

// Check refuses a file whose owner is not the account mirror runs as, SYSTEM, or Administrators, and a file whose
// access list has an allow entry that gives any right but SYNCHRONIZE to another account. Inherited entries count,
// deny entries are fine, and a file without an access list (a NULL DACL) is refused, because that gives every
// account full access (https://learn.microsoft.com/en-us/windows/win32/secauthz/null-dacls-and-empty-dacls). It
// reads the owner and the list from the open handle, which needs READ_CONTROL; os.Open asks for it.
func Check(f *os.File) error {
	return check(f, false)
}

// CheckDir runs Check on an open folder, and also refuses an allow entry that new files and folders in it do not
// inherit ("OI" and "CI"). A file that SQLite or os.Root creates without a security descriptor gets the inheritable
// entries of its folder, and the default access list of the process token when the folder has none
// (https://learn.microsoft.com/en-us/windows/win32/secauthz/dacl-for-a-new-object); that list is not checked.
func CheckDir(f *os.File) error {
	return check(f, true)
}

func check(f *os.File, dir bool) error {
	trusted, err := trustedSIDs()
	if err != nil {
		return err
	}
	h := windows.Handle(f.Fd())
	if err := checkOwner(h, trusted); err != nil {
		return err
	}
	return checkDACL(h, trusted, dir)
}

// trustedSIDs returns the accounts that may own and read a private file: the user of the process token, SYSTEM, and
// the group Administrators. An administrator and the system can take any file anyway, through the privileges to
// take ownership and to back up and restore.
func trustedSIDs() ([]*windows.SID, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("cannot read the account mirror runs as: %w", err)
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, fmt.Errorf("cannot name SYSTEM: %w", err)
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return nil, fmt.Errorf("cannot name Administrators: %w", err)
	}
	return []*windows.SID{user.User.Sid, system, admins}, nil
}

func isTrusted(sid *windows.SID, trusted []*windows.SID) bool {
	for _, t := range trusted {
		if sid.Equals(t) {
			return true
		}
	}
	return false
}

func checkOwner(h windows.Handle, trusted []*windows.SID) error {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("cannot read the owner of the file: %w", err)
	}
	owner, _, err := sd.Owner()
	switch {
	case err != nil:
		return fmt.Errorf("cannot read the owner of the file: %w", err)
	case owner == nil:
		return errors.New("cannot read the owner of the file: it has none")
	case !isTrusted(owner, trusted):
		return &Error{Owner: true, detail: "the file belongs to " + owner.String() + fix}
	}
	return nil
}

// checkDACL walks the entries of the access list. The type and the rights of an entry come from the list itself;
// its account comes from the SDDL text of the list, because reading the SID that follows an entry in memory would
// need package unsafe. The number and the types of both must agree.
func checkDACL(h windows.Handle, trusted []*windows.SID, dir bool) error {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("cannot read the access list of the file: %w", err)
	}
	dacl, _, err := sd.DACL()
	switch {
	case errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) || (err == nil && dacl == nil):
		return &Error{detail: "the file has no access list, which gives every account full access" + fix}
	case err != nil:
		return fmt.Errorf("cannot read the access list of the file: %w", err)
	}
	entries, err := parseDACL(sd.String())
	if err != nil {
		return err
	}
	if len(entries) != int(dacl.AceCount) {
		return errSDDL
	}
	for i := uint16(0); i < dacl.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			return fmt.Errorf("cannot read the access list of the file: %w", err)
		}
		if err := checkEntry(ace, entries[i], trusted, dir); err != nil {
			return err
		}
	}
	return nil
}

func checkEntry(ace *windows.ACCESS_ALLOWED_ACE, e entry, trusted []*windows.SID, dir bool) error {
	switch ace.Header.AceType {
	case windows.ACCESS_DENIED_ACE_TYPE:
		if e.typ != "D" {
			return errSDDL
		}
		return nil
	case accessDeniedObjectACEType, accessDeniedCallbackACEType, accessDeniedCallbackObjectACEType:
		return nil
	case windows.ACCESS_ALLOWED_ACE_TYPE:
		if e.typ != "A" {
			return errSDDL
		}
	}
	// Every other type counts as an allow entry: one that this check does not know must not open the file.
	if ace.Mask&^harmless == 0 {
		return nil
	}
	sid, err := windows.StringToSid(e.sid)
	if err != nil {
		return &Error{detail: "an entry of the access list names an account that Windows does not know" + fix}
	}
	if !isTrusted(sid, trusted) {
		return &Error{detail: fmt.Sprintf("the access list gives %s the rights 0x%x%s", sid, uint32(ace.Mask), fix)}
	}
	const inherit = windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE
	if dir && ace.Header.AceFlags&inherit != inherit {
		return &Error{detail: fmt.Sprintf("the access list gives %s rights that new files in the folder do not "+
			"inherit; apply every entry to this folder, subfolders, and files, with inheritance from the parent off",
			sid)}
	}
	return nil
}

// protectedDACL is the access list of a file that Create makes: full access for SYSTEM, Administrators, and the
// account mirror runs as. "P" protects it, so the file inherits no entry from its folder.
const protectedDACL = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;%s)"

// Create creates a new file for reading and writing with the access list protectedDACL, set by the call that
// creates the file, so no other account can open it between the create and a later change of the list. It fails
// with fs.ErrExist when the name exists. FILE_FLAG_OPEN_REPARSE_POINT keeps the call from following a link at the
// path, as os.OpenFile does for O_CREATE|O_EXCL (src/syscall/syscall_windows.go in Go 1.27), so a dangling link
// cannot make it create a file elsewhere.
func Create(path string) (*os.File, error) {
	sa, err := attributes(protectedDACL)
	if err != nil {
		return nil, err
	}
	name, err := windows.UTF16PtrFromString(longPath(path))
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, sa, windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

// attributes builds the security attributes of a new file or folder from an SDDL format with one %s for the SID of
// the account mirror runs as.
func attributes(format string) (*windows.SecurityAttributes, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("cannot read the account mirror runs as: %w", err)
	}
	sd, err := windows.SecurityDescriptorFromString(fmt.Sprintf(format, user.User.Sid))
	if err != nil {
		return nil, fmt.Errorf("cannot build the access list of a new file: %w", err)
	}
	return &windows.SecurityAttributes{
		// The size of the structure, which the call checks. reflect reads it without package unsafe.
		Length:             uint32(reflect.TypeFor[windows.SecurityAttributes]().Size()),
		SecurityDescriptor: sd,
	}, nil
}
