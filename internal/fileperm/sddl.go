// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package fileperm

import (
	"errors"
	"strings"
)

// entry is one access control entry as the SDDL text of a DACL shows it: the type, such as "A" for allow and "D" for
// deny, and the account, as a SID string such as "S-1-5-32-545" or an alias such as "BU".
type entry struct {
	typ, sid string
}

// errSDDL refuses a DACL whose text does not have the expected form. The text comes from Windows, but a form that
// this reader does not know could hide an entry, so the check fails closed.
var errSDDL = errors.New("the access list of the file has a form that mirror cannot read")

// parseDACL reads the entries of the DACL of a security descriptor in the Security Descriptor Definition Language:
// "D:", the flags "P", "AI", and "AR", then one "(type;flags;rights;object;inherited object;account)" per entry
// (https://learn.microsoft.com/en-us/windows/win32/secauthz/security-descriptor-string-format,
// https://learn.microsoft.com/en-us/windows/win32/secauthz/ace-strings). Windows may put the owner ("O:") and the
// group ("G:") before it, also when only the DACL was asked for; they are skipped. A colon follows only the letter
// of a part, and a SID or an alias holds none, so the first "D:" starts the DACL. It returns the entries in the
// order of the list. Anything else is refused: a missing DACL ("D:NO_ACCESS_CONTROL"), a conditional entry, which
// holds parentheses of its own, an entry with a resource attribute, which has a seventh field, and a SACL ("S:")
// after the DACL.
func parseDACL(s string) ([]entry, error) {
	head, rest, ok := strings.Cut(s, "D:")
	if !ok || strings.ContainsAny(head, "()") {
		return nil, errSDDL
	}
	flags, rest, hasEntries := strings.Cut(rest, "(")
	switch {
	case strings.Trim(flags, "PAIR") != "":
		return nil, errSDDL
	case !hasEntries:
		// An empty list: no account has a right.
		return nil, nil
	}
	var out []entry
	for {
		body, after, ok := strings.Cut(rest, ")")
		if !ok || strings.ContainsRune(body, '(') {
			return nil, errSDDL
		}
		f := strings.Split(body, ";")
		if len(f) != 6 || f[0] == "" || f[5] == "" {
			return nil, errSDDL
		}
		out = append(out, entry{typ: f[0], sid: f[5]})
		if after == "" {
			return out, nil
		}
		if rest, ok = strings.CutPrefix(after, "("); !ok {
			return nil, errSDDL
		}
	}
}
