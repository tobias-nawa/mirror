// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build windows

package server

import (
	"errors"
	"fmt"
	"os"
	"runtime"

	"golang.org/x/sys/windows"
)

// impersonateNamedPipeClient is ImpersonateNamedPipeClient of advapi32.dll, which golang.org/x/sys/windows v0.50.0
// does not have (https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-impersonatenamedpipeclient).
var impersonateNamedPipeClient = windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateNamedPipeClient")

// accept waits for a client on the free instance with ConnectNamedPipe and the event of the acceptor, so that close
// ends the wait with CancelIoEx. It creates the next instance before it returns the connected one, so the name always
// has an instance that this process owns. When all instances are in use, the connected one is the 17th: it gets
// busy and then becomes the free instance again (busyConn), so the name never lapses (decision 0047).
func (a *pipeAcceptor) accept() (localConn, error) {
	h, err := a.connect()
	if err != nil {
		return nil, err
	}
	next, err := a.create(false)
	limit := errors.Is(err, errInstanceLimit)
	if err != nil && !limit {
		_ = windows.CloseHandle(h)
		return nil, &fatalError{err: err}
	}
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		closeHandles(h, next)
		return nil, errClosedLocal
	}
	a.pending = next
	a.mu.Unlock()
	if limit {
		return &busyConn{a: a, h: h}, nil
	}
	f := os.NewFile(uintptr(h), a.name)
	if f == nil {
		return nil, &fatalError{err: errors.New("cannot use a connected instance of the pipe")}
	}
	return &pipeConn{File: f, h: h}, nil
}

// connect waits until a client connects to the free instance, creating it first when there is none, and returns it.
func (a *pipeAcceptor) connect() (windows.Handle, error) {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return windows.InvalidHandle, errClosedLocal
	}
	if a.pending == windows.InvalidHandle {
		h, err := a.create(false)
		if err != nil {
			a.mu.Unlock()
			return windows.InvalidHandle, &fatalError{err: err}
		}
		a.pending = h
	}
	h := a.pending
	if err := windows.ResetEvent(a.event); err != nil {
		a.mu.Unlock()
		return windows.InvalidHandle, &fatalError{err: err}
	}
	// Issued under the lock, so close either sees closed first or finds the wait to cancel.
	err := windows.ConnectNamedPipe(h, a.ov)
	a.waiting = true
	a.mu.Unlock()
	if errors.Is(err, windows.ERROR_IO_PENDING) {
		if _, werr := windows.WaitForSingleObject(a.event, windows.INFINITE); werr != nil {
			return windows.InvalidHandle, &fatalError{err: werr}
		}
		var n uint32
		err = windows.GetOverlappedResult(h, a.ov, &n, false)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.waiting = false
	switch {
	case a.closed:
		return windows.InvalidHandle, a.release()
	case err == nil, errors.Is(err, windows.ERROR_PIPE_CONNECTED):
		// ERROR_PIPE_CONNECTED: the client connected between CreateNamedPipe and ConnectNamedPipe.
		a.pending = windows.InvalidHandle
		return h, nil
	}
	// A client that connected and closed at once (ERROR_NO_DATA): disconnect the instance and keep it as the free
	// one, as ConnectNamedPipe requires before the next client. Closing it could leave the name without an instance.
	if derr := windows.DisconnectNamedPipe(h); derr != nil {
		_ = windows.CloseHandle(h)
		a.pending = windows.InvalidHandle
		return windows.InvalidHandle, &fatalError{err: fmt.Errorf("cannot disconnect an instance of the pipe: %w", derr)}
	}
	return windows.InvalidHandle, fmt.Errorf("waiting for a client: %w", err)
}

// reuse disconnects the instance of a client that got busy and keeps it as the free instance. After close, or when
// a free instance exists, it closes the instance instead.
func (a *pipeAcceptor) reuse(h windows.Handle) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	err := windows.DisconnectNamedPipe(h)
	if err != nil || a.closed || a.pending != windows.InvalidHandle {
		_ = windows.CloseHandle(h)
		return err
	}
	a.pending = h
	return nil
}

// closeHandles closes the handles that are valid.
func closeHandles(hs ...windows.Handle) {
	for _, h := range hs {
		if h != windows.InvalidHandle {
			_ = windows.CloseHandle(h)
		}
	}
}

// release closes the free instance and the event after close, once no wait uses them. The caller holds the lock.
func (a *pipeAcceptor) release() error {
	if a.pending != windows.InvalidHandle {
		_ = windows.CloseHandle(a.pending)
		a.pending = windows.InvalidHandle
	}
	if a.event != 0 {
		_ = windows.CloseHandle(a.event)
		a.event = 0
	}
	return errClosedLocal
}

// close ends the wait for a client and closes the free instance. A wait in progress is canceled, and the accept
// that waits closes the instance when the cancel completed.
func (a *pipeAcceptor) close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return nil
	}
	a.closed = true
	if a.waiting {
		_ = windows.CancelIoEx(a.pending, a.ov)
		return nil
	}
	_ = a.release()
	return nil
}

// pipeConn is a connected instance. os.File gives it deadlines: since Go 1.25 a handle opened with
// FILE_FLAG_OVERLAPPED gets them (https://go.dev/doc/go1.25#os).
type pipeConn struct {
	*os.File
	h windows.Handle
}

// Caller reads the account of the sender of the last message read: ImpersonateNamedPipeClient on a goroutine
// locked to its thread, the thread token opened as self (the identification level cannot open it in the
// impersonated context), GetTokenUser, and RevertToSelf. A thread whose RevertToSelf failed stays locked and ends
// with its goroutine, so it serves nothing else.
func (c *pipeConn) Caller() (Peer, error) {
	type result struct {
		sid *windows.SID
		err error
	}
	ch := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		sid, err, reverted := impersonate(c.h)
		if reverted {
			runtime.UnlockOSThread()
		}
		ch <- result{sid, err}
	}()
	r := <-ch
	if r.err != nil {
		return Peer{}, r.err
	}
	var pid uint32
	if err := windows.GetNamedPipeClientProcessId(c.h, &pid); err != nil {
		return Peer{}, fmt.Errorf("cannot read the process id of the caller: %w", err)
	}
	p := Peer{ID: r.sid.String(), IDKind: "sid", PID: int(pid)}
	if name, domain, _, err := r.sid.LookupAccount(""); err == nil {
		p.Name = name
		if domain != "" {
			p.Name = domain + `\` + name
		}
	}
	return p, nil
}

// impersonate returns the SID of the client of h. reverted is false when the thread may still act for the client.
func impersonate(h windows.Handle) (sid *windows.SID, err error, reverted bool) {
	if r, _, e := impersonateNamedPipeClient.Call(uintptr(h)); r == 0 {
		return nil, fmt.Errorf("cannot read the account of the caller: %w", e), true
	}
	sid, err = threadUser()
	if rerr := windows.RevertToSelf(); rerr != nil {
		return nil, fmt.Errorf("cannot end the impersonation: %w", rerr), false
	}
	return sid, err, true
}

func threadUser() (*windows.SID, error) {
	thread, err := windows.GetCurrentThread()
	if err != nil {
		return nil, err
	}
	var tok windows.Token
	if err := windows.OpenThreadToken(thread, windows.TOKEN_QUERY, true, &tok); err != nil {
		return nil, fmt.Errorf("cannot open the token of the caller: %w", err)
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("cannot read the account of the caller: %w", err)
	}
	return u.User.Sid.Copy()
}
