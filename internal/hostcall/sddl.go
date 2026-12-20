// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package hostcall

import (
	"errors"
	"strings"
)

// aceText is one access control entry as the SDDL text of a DACL shows it: the type, such as "A" for allow, and the
// account, as a SID string or an alias such as "SY".
type aceText struct {
	typ, sid string
}

// errSDDL refuses a DACL whose text does not have the expected form: a form that this reader does not know could
// hide an entry, so the check fails closed.
var errSDDL = errors.New("the access list has a form that mirror cannot read")

// parseDACL reads the entries of the DACL in the SDDL text of a security descriptor, in the order of the list
// (https://learn.microsoft.com/en-us/windows/win32/secauthz/security-descriptor-string-format,
// https://learn.microsoft.com/en-us/windows/win32/secauthz/ace-strings). It reads the same form as the check of
// private files in internal/fileperm: the owner and the group before "D:" are skipped; a missing DACL, a
// conditional entry, an entry with a resource attribute, and a SACL after the DACL are refused. The account of an
// entry is read from the text because reading the SID that follows an entry in memory would need package unsafe.
func parseDACL(s string) ([]aceText, error) {
	head, rest, ok := strings.Cut(s, "D:")
	if !ok || strings.ContainsAny(head, "()") {
		return nil, errSDDL
	}
	flags, rest, hasEntries := strings.Cut(rest, "(")
	switch {
	case strings.Trim(flags, "PAIR") != "":
		return nil, errSDDL
	case !hasEntries:
		return nil, nil
	}
	var out []aceText
	for {
		body, after, ok := strings.Cut(rest, ")")
		if !ok || strings.ContainsRune(body, '(') {
			return nil, errSDDL
		}
		f := strings.Split(body, ";")
		if len(f) != 6 || f[0] == "" || f[5] == "" {
			return nil, errSDDL
		}
		out = append(out, aceText{typ: f[0], sid: f[5]})
		if after == "" {
			return out, nil
		}
		if rest, ok = strings.CutPrefix(after, "("); !ok {
			return nil, errSDDL
		}
	}
}
