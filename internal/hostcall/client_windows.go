// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build windows

package hostcall

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"time"

	"golang.org/x/sys/windows"
)

// pipeName is the form of the name that the server writes to the file pipe: \\.\pipe\mirror- and 16 random bytes in
// hex. A name of another form is refused, so the client opens nothing but a local pipe.
var pipeName = regexp.MustCompile(`^\\\\\.\\pipe\\mirror-[0-9a-f]{32}$`)

// pipeRights are the rights the client asks for: read and write data, read the attributes and the owner. They are
// the rights the server grants the group, one by one; GENERIC_READ and GENERIC_WRITE would ask for more and be
// refused to a member of the group (https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights).
const pipeRights = windows.FILE_READ_DATA | windows.FILE_WRITE_DATA | windows.FILE_READ_ATTRIBUTES |
	windows.READ_CONTROL | windows.SYNCHRONIZE

// busyWait is how long the client waits for a free instance of the pipe.
const busyWait = 5 * time.Second

// waitNamedPipe is WaitNamedPipeW of kernel32.dll, which golang.org/x/sys/windows v0.50.0 does not have
// (https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-waitnamedpipew).
var waitNamedPipe = windows.NewLazySystemDLL("kernel32.dll").NewProc("WaitNamedPipeW")

// open reads the name of the pipe, checks the socket folder and its parents, opens the pipe at the identification
// level, and checks its owner, before anything is sent (docs/concepts/11-host-operation.md, Windows).
func (c *Client) open(_ context.Context) (conn, error) {
	dir, err := absFolder(c.Dir)
	if err != nil {
		return nil, err
	}
	file := filepath.Join(dir, PipeFile)
	name, err := readPipeName(file)
	if err != nil {
		return nil, c.openError(file, err)
	}
	owner, err := c.checkFolder(dir)
	if err != nil {
		return nil, c.openError(file, err)
	}
	h, err := openPipe(name)
	if err != nil {
		return nil, c.openError(file, err)
	}
	if err := checkPipeOwner(h, owner); err != nil {
		_ = windows.CloseHandle(h)
		return nil, &RefusedError{Path: file, Reason: err.Error(), Fix: fixRights}
	}
	f := os.NewFile(uintptr(h), name)
	if f == nil {
		return nil, fmt.Errorf("cannot use the pipe %s", name)
	}
	return f, nil
}

// readPipeName reads the file pipe. It must be a regular file that holds a name of the form pipeName.
func readPipeName(file string) (string, error) {
	info, err := lstat(file)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || isLink(info) {
		return "", &FolderError{Dir: filepath.Dir(file), Reason: file + " is not a regular file", Fix: fixRights}
	}
	f, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 128))
	if err != nil {
		return "", err
	}
	if !pipeName.Match(data) {
		return "", &FolderError{Dir: filepath.Dir(file), Reason: file + " does not hold the name of a pipe of mirror",
			Fix: "Restart mirror."}
	}
	return string(data), nil
}

// checkFolder runs the checks of the folder for the caller and returns the owner of the folder.
func (c *Client) checkFolder(dir string) (*windows.SID, error) {
	a, err := lookupAccounts(c.Group, c.Service)
	if err != nil {
		return nil, err
	}
	r := winRule{
		owners:       present(a.service, a.system, a.self),
		allowed:      present(a.service, a.system, a.admins, a.group, a.self),
		parentOwners: present(a.system, a.admins, a.installer, a.service, a.self),
	}
	if !c.Configured {
		r.owners = present(a.self, a.system, a.admins)
		r.ownerNames = "you, SYSTEM, or Administrators"
		r.ownerFix = "Set host.socket_dir in the config file, or run the command in the folder that holds mirror-data."
	}
	return checkTree(dir, r)
}

// openPipe opens the client end of the pipe. SECURITY_IDENTIFICATION lets the server learn the account but not act
// as it (https://learn.microsoft.com/en-us/windows/win32/secauthz/impersonation-levels). When every instance is in
// use, it waits once for a free one.
func openPipe(name string) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return windows.InvalidHandle, err
	}
	open := func() (windows.Handle, error) {
		return windows.CreateFile(p, pipeRights, 0, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
	}
	h, err := open()
	if !errors.Is(err, windows.ERROR_PIPE_BUSY) {
		return h, err
	}
	// The pointer is passed as a number, as LazyProc.Call takes it; KeepAlive keeps the name alive during the call.
	// Go does not move objects on the heap.
	r, _, werr := waitNamedPipe.Call(reflect.ValueOf(p).Pointer(), uintptr(busyWait.Milliseconds()))
	runtime.KeepAlive(p)
	if r == 0 {
		if errors.Is(werr, windows.ERROR_FILE_NOT_FOUND) {
			return windows.InvalidHandle, werr
		}
		return windows.InvalidHandle, errBusy
	}
	h, err = open()
	if errors.Is(err, windows.ERROR_PIPE_BUSY) {
		return windows.InvalidHandle, errBusy
	}
	return h, err
}

// checkPipeOwner refuses a pipe whose owner is not the owner of the socket folder: a process that created a pipe of
// that name gets nothing from the command.
func checkPipeOwner(h windows.Handle, owner *windows.SID) error {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("cannot read the owner of the pipe: %w", err)
	}
	o, _, err := sd.Owner()
	if err != nil || o == nil {
		return errors.New("cannot read the owner of the pipe")
	}
	if !o.Equals(owner) {
		return fmt.Errorf("the pipe belongs to %s, the socket folder to %s", accountName(o), accountName(owner))
	}
	return nil
}

// openError maps an error of the checks or the open to the errors of Call.
func (c *Client) openError(path string, err error) error {
	var fe *FolderError
	var e *Error
	switch {
	case errors.As(err, &fe):
		return &RefusedError{Path: path, Reason: fe.Reason, Fix: fe.Fix}
	case errors.As(err, &e):
		return e
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, windows.ERROR_FILE_NOT_FOUND):
		return &NotRunningError{Path: path}
	case errors.Is(err, fs.ErrPermission), errors.Is(err, windows.ERROR_ACCESS_DENIED):
		return &AccessError{Path: path, Group: c.Group}
	}
	return fmt.Errorf("cannot open %s: %w", path, err)
}

// Answering is false on Windows: the start finds another mirror through FILE_FLAG_FIRST_PIPE_INSTANCE.
func Answering(string) bool { return false }
