// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package installer

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// writeRights are the access rights that change a file or a folder, its list, or its owner, or that hold such a
// right: FILE_WRITE_DATA (FILE_ADD_FILE), FILE_APPEND_DATA (FILE_ADD_SUBDIRECTORY), FILE_WRITE_EA,
// FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES, DELETE, WRITE_DAC, WRITE_OWNER, ACCESS_SYSTEM_SECURITY,
// MAXIMUM_ALLOWED, GENERIC_ALL, and GENERIC_WRITE
// (https://learn.microsoft.com/en-us/windows/win32/fileio/file-access-rights-constants,
// https://learn.microsoft.com/en-us/windows/win32/secauthz/access-mask).
const writeRights = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000 | 0x01000000 | 0x02000000 |
	0x10000000 | 0x40000000

// readAliases are the SDDL right strings that only read, list, or run
// (https://learn.microsoft.com/en-us/windows/win32/secauthz/ace-strings). Every other string counts as a right to
// change, so a string this list does not know never passes.
var readAliases = map[string]bool{"FR": true, "FX": true, "GR": true, "GX": true, "RC": true, "RP": true,
	"LC": true, "LO": true, "SW": true, "CR": true, "KR": true, "KX": true}

// errNoList is a file without an access list, which gives every account full access.
var errNoList = errors.New("it has no access list, which gives every account full access")

// CheckSDDL refuses a security descriptor in SDDL text whose owner is not trusted, or whose access list allows an
// account that is not trusted a right to change the object. Deny entries are fine. An inherit-only entry counts as
// well: it gives the right on what is created below.
func CheckSDDL(sddl string, trusted func(sid string) bool) error {
	owner, ok := sddlPart(sddl, "O:")
	if !ok || !trusted(owner) {
		return fmt.Errorf("it belongs to %s; the installer keeps only what SYSTEM, Administrators, or the service "+
			"account own", printableSID(owner))
	}
	dacl, ok := sddlPart(sddl, "D:")
	if !ok || strings.Contains(dacl, "NO_ACCESS_CONTROL") {
		return errNoList
	}
	_, entries, _ := strings.Cut(dacl, "(")
	for _, e := range strings.Split(strings.TrimSuffix(entries, ")"), ")(") {
		fields := strings.Split(e, ";")
		if len(fields) < 6 {
			return fmt.Errorf("cannot read the access list entry %q", e)
		}
		typ, rights, sid := fields[0], fields[2], fields[5]
		if typ == "D" || typ == "OD" || typ == "XD" {
			continue
		}
		if changes(rights) && !trusted(sid) {
			return fmt.Errorf("the access list gives %s the rights %s; remove the folder or the file, or give "+
				"that account read rights only", printableSID(sid), rights)
		}
	}
	return nil
}

// sddlPart returns the text after the prefix up to the next part of the descriptor.
func sddlPart(sddl, prefix string) (string, bool) {
	i := strings.Index(sddl, prefix)
	if i < 0 {
		return "", false
	}
	rest := sddl[i+len(prefix):]
	end := len(rest)
	for _, next := range []string{"O:", "G:", "D:", "S:"} {
		// An entry "(...)" may hold such letters inside it, so only a part that follows ")" or starts the text ends
		// this one; the owner and the group end at the next prefix.
		if j := strings.Index(rest, next); j >= 0 && j < end && (prefix != "D:" || j == 0 || rest[j-1] == ')') {
			end = j
		}
	}
	return rest[:end], true
}

// changes reports whether an SDDL right string holds a right to change.
func changes(rights string) bool {
	if strings.HasPrefix(rights, "0x") || strings.HasPrefix(rights, "0X") {
		mask, err := strconv.ParseUint(rights[2:], 16, 32)
		return err != nil || mask&writeRights != 0
	}
	if len(rights)%2 != 0 || rights == "" {
		return true
	}
	for i := 0; i < len(rights); i += 2 {
		if !readAliases[rights[i:i+2]] {
			return true
		}
	}
	return false
}

// printableSID shows a SID from the system for a message; it holds only letters, digits, and "-".
func printableSID(s string) string {
	for _, c := range s {
		if !isLetter(byte(c)) && (c < '0' || c > '9') && c != '-' || c > 0x7f {
			return "an account that cannot be shown"
		}
	}
	if s == "" {
		return "no account"
	}
	return s
}
