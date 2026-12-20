// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build windows

package hostcall

import (
	"fmt"
	"reflect"
	"testing"

	"golang.org/x/sys/windows"
)

func selfSID(t *testing.T) *windows.SID {
	t.Helper()
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return u.User.Sid
}

// mkPrivate creates a folder owned by this account, with full control for it, SYSTEM, and Administrators, and the
// entries extra in SDDL. An elevated administrator would otherwise make Administrators the owner.
func mkPrivate(t *testing.T, dir, extra string) error {
	self := selfSID(t).String()
	sd, err := windows.SecurityDescriptorFromString(fmt.Sprintf(
		"O:%sD:P(A;OICI;FA;;;%s)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)%s", self, self, extra))
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{Length: uint32(reflect.TypeFor[windows.SecurityAttributes]().Size()),
		SecurityDescriptor: sd}
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	return windows.CreateDirectory(p, sa)
}
