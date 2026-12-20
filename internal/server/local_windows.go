// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build windows

package server

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"

	"golang.org/x/sys/windows"
)

// pipeFile holds the name of the pipe in the socket folder.
const pipeFile = "pipe"

// The settings of the pipe (docs/concepts/11-host-operation.md, Windows).
const (
	// pipeInstances is MaxLocalCalls and one instance that waits for the next client.
	pipeInstances = MaxLocalCalls + 1
	// pipeBuffer is the size of the buffers the system reserves for each end; a request frame fits whole.
	pipeBuffer = 64 << 10
	pipeMode   = windows.PIPE_TYPE_BYTE | windows.PIPE_READMODE_BYTE | windows.PIPE_WAIT | windows.PIPE_REJECT_REMOTE_CLIENTS
	// callRights are FILE_READ_DATA, FILE_WRITE_DATA, FILE_READ_ATTRIBUTES, READ_CONTROL, and SYNCHRONIZE, one by
	// one: FILE_GENERIC_WRITE holds FILE_CREATE_PIPE_INSTANCE, which would let a caller create an instance
	// (https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights).
	callRights = "0x120083"
)

// openAcceptor creates the socket folder when it is missing, runs the checks of the start, creates the first
// instance of a pipe with a new random name, and writes the name to the file pipe.
func openAcceptor(cfg LocalConfig) (acceptor, string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, "", fmt.Errorf("cannot read the account mirror runs as: %w", err)
	}
	self := user.User.Sid.String()
	group, err := groupSDDL(cfg.Group)
	if err != nil {
		return nil, "", err
	}
	if err := createFolder(cfg.Dir, self, group); err != nil {
		return nil, "", err
	}
	if err := cfg.CheckFolder(cfg.Dir, cfg.Group); err != nil {
		return nil, "", err
	}
	file := filepath.Join(cfg.Dir, pipeFile)
	if info, err := os.Lstat(file); err == nil && !info.Mode().IsRegular() {
		return nil, "", fmt.Errorf("socket folder %s: %s is not a regular file. Remove it", cfg.Dir, file)
	}
	a, err := newPipeAcceptor(self, group)
	if err != nil {
		return nil, "", err
	}
	if err := os.WriteFile(file, []byte(a.name), 0o600); err != nil {
		_ = a.close()
		return nil, "", fmt.Errorf("socket folder %s: cannot write the name of the pipe: %w", cfg.Dir, err)
	}
	return a, file, nil
}

// groupSDDL returns host.group as a SID string for SDDL, or "" without a group.
func groupSDDL(group string) (string, error) {
	if group == "" {
		return "", nil
	}
	if strings.HasPrefix(group, "S-") {
		sid, err := windows.StringToSid(group)
		if err != nil {
			return "", fmt.Errorf("host.group %q is not a SID: %w", group, err)
		}
		return sid.String(), nil
	}
	sid, _, _, err := windows.LookupSID("", group)
	if err != nil {
		return "", fmt.Errorf("host.group %q: %w", group, err)
	}
	return sid.String(), nil
}

// createFolder creates a missing socket folder with the owner and the access list of the installer: the account
// mirror runs as, with full control for it, SYSTEM, and Administrators, and read for the group, inherited by the file
// pipe. A folder that exists keeps its list; the checks decide.
func createFolder(dir, self, group string) error {
	sddl := fmt.Sprintf("O:%sD:P(A;OICI;FA;;;%s)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", self, self)
	if group != "" {
		sddl += fmt.Sprintf("(A;OICI;FR;;;%s)", group)
	}
	sa, err := attributes(sddl)
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return fmt.Errorf("socket folder %s: %w", dir, err)
	}
	err = windows.CreateDirectory(name, sa)
	if err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return fmt.Errorf("socket folder %s: %w", dir, err)
	}
	return nil
}

// attributes builds the security attributes of a new object from SDDL.
func attributes(sddl string) (*windows.SecurityAttributes, error) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, fmt.Errorf("cannot build a security descriptor: %w", err)
	}
	return &windows.SecurityAttributes{
		// The size of the structure, which the call checks. reflect reads it without package unsafe.
		Length:             uint32(reflect.TypeFor[windows.SecurityAttributes]().Size()),
		SecurityDescriptor: sd,
	}, nil
}

// removeLocal removes the file pipe at a stop.
func removeLocal(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("local socket: %w", err)
	}
	return nil
}

// pipeAcceptor keeps one free instance of the pipe that waits for a client.
type pipeAcceptor struct {
	name  string
	sa    *windows.SecurityAttributes
	owner *windows.SID
	// dacl is the access list the instances must have, as SDDL text.
	dacl  string
	event windows.Handle
	ov    *windows.Overlapped

	mu      sync.Mutex
	pending windows.Handle
	waiting bool
	closed  bool
}

func newPipeAcceptor(self, group string) (*pipeAcceptor, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	sddl := fmt.Sprintf("O:%sD:P(A;;FA;;;%s)(A;;%s;;;SY)(A;;%s;;;BA)", self, self, callRights, callRights)
	if group != "" {
		sddl += fmt.Sprintf("(A;;%s;;;%s)", callRights, group)
	}
	sa, err := attributes(sddl)
	if err != nil {
		return nil, err
	}
	owner, _, err := sa.SecurityDescriptor.Owner()
	if err != nil {
		return nil, err
	}
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, fmt.Errorf("local socket: %w", err)
	}
	a := &pipeAcceptor{name: `\\.\pipe\mirror-` + hex.EncodeToString(b[:]), sa: sa, owner: owner,
		dacl: entriesText(sa.SecurityDescriptor.String()), event: event, ov: &windows.Overlapped{HEvent: event}}
	if a.pending, err = a.create(true); err != nil {
		_ = windows.CloseHandle(event)
		return nil, err
	}
	return a, nil
}

// entriesText returns the entries of the DACL in the SDDL text of a security descriptor, without its flags.
func entriesText(sddl string) string {
	_, d, _ := strings.Cut(sddl, "D:")
	d, _, _ = strings.Cut(d, "S:")
	if i := strings.IndexByte(d, '('); i >= 0 {
		return d[i:]
	}
	return ""
}

// create creates one instance and checks its owner and access list before any client can connect to it. Only the
// first instance has FILE_FLAG_FIRST_PIPE_INSTANCE: a name in use then stops the start.
func (a *pipeAcceptor) create(first bool) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(a.name)
	if err != nil {
		return windows.InvalidHandle, err
	}
	flags := uint32(windows.PIPE_ACCESS_DUPLEX | windows.FILE_FLAG_OVERLAPPED)
	if first {
		flags |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
	}
	h, err := windows.CreateNamedPipe(name, flags, pipeMode, pipeInstances, pipeBuffer, pipeBuffer, 0, a.sa)
	if err != nil {
		return windows.InvalidHandle, fmt.Errorf("cannot create an instance of the pipe: %w", err)
	}
	if err := a.check(h); err != nil {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, err
	}
	return h, nil
}

// check refuses an instance whose owner or access list is not the one this process set.
func (a *pipeAcceptor) check(h windows.Handle) error {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("cannot read the security of an instance of the pipe: %w", err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.Equals(a.owner) {
		return errors.New("an instance of the pipe has another owner than the account mirror runs as")
	}
	if got := entriesText(sd.String()); got != a.dacl {
		return fmt.Errorf("an instance of the pipe has the access list %s, not %s", got, a.dacl)
	}
	return nil
}
