// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build windows

package server

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// openPipe opens the client end of the pipe of l at the impersonation level qos, as the command does.
func openPipe(t *testing.T, l *Local, qos uint32) (*os.File, error) {
	t.Helper()
	name, err := os.ReadFile(l.Path())
	if err != nil {
		t.Fatal(err)
	}
	p, err := windows.UTF16PtrFromString(string(name))
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(p, windows.FILE_READ_DATA|windows.FILE_WRITE_DATA|windows.FILE_READ_ATTRIBUTES|
		windows.READ_CONTROL|windows.SYNCHRONIZE, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|qos, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), string(name)), nil
}

func dialLocal(t *testing.T, l *Local) io.ReadWriteCloser {
	t.Helper()
	f, err := openPipe(t, l, windows.SECURITY_IDENTIFICATION)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func selfSID(t *testing.T) *windows.SID {
	t.Helper()
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return u.User.Sid
}

func checkPeer(t *testing.T, p Peer, err error) {
	t.Helper()
	if err != nil || p.IDKind != "sid" || p.ID != selfSID(t).String() || p.PID != os.Getpid() || p.Name == "" {
		t.Errorf("caller %+v, %v; want %s and pid %d", p, err, selfSID(t), os.Getpid())
	}
}

func TestPipeNameAndOwner(t *testing.T) {
	dir := filepath.Join(shortDir(t), "run")
	l := openTestLocal(t, dir, newRecorder())
	name, err := os.ReadFile(l.Path())
	if err != nil || !regexp.MustCompile(`^\\\\\.\\pipe\\mirror-[0-9a-f]{32}$`).Match(name) {
		t.Fatalf("pipe file %q, %v", name, err)
	}
	f := dialLocal(t, l).(*os.File)
	defer f.Close()
	sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := sd.Owner()
	if err != nil || !owner.Equals(selfSID(t)) {
		t.Errorf("pipe owner %v, %v", owner, err)
	}
	if strings.Contains(sd.String(), ";WD)") || strings.Contains(sd.String(), ";AN)") {
		t.Errorf("the pipe grants Everyone or the anonymous account: %s", sd)
	}
	fsd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if o, _, err := fsd.Owner(); err != nil || !o.Equals(selfSID(t)) {
		t.Errorf("folder owner %v, %v", o, err)
	}
}

func TestPipeRefusesAnonymous(t *testing.T) {
	r := newRecorder()
	close(r.release)
	l := openTestLocal(t, shortDir(t), r)
	f, err := openPipe(t, l, windows.SECURITY_ANONYMOUS)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(f)
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.errs) != 1 || r.errs[0] == nil {
		t.Errorf("an anonymous caller was named: %+v, %v", r.callers, r.errs)
	}
}

func TestPipeStartChecks(t *testing.T) {
	dir := shortDir(t)
	if err := os.Mkdir(filepath.Join(dir, pipeFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenLocal(LocalConfig{Dir: dir, Handler: newRecorder(), CheckFolder: noCheck}); err == nil ||
		!strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("a folder named pipe: %v", err)
	}
	if _, err := OpenLocal(LocalConfig{Dir: shortDir(t), Group: "no-such-group-of-mirror", Handler: newRecorder(),
		CheckFolder: noCheck}); err == nil || !strings.Contains(err.Error(), "host.group") {
		t.Errorf("unknown group: %v", err)
	}
	if _, err := OpenLocal(LocalConfig{Dir: shortDir(t), Group: "S-1-x", Handler: newRecorder(),
		CheckFolder: noCheck}); err == nil {
		t.Errorf("a broken SID passed")
	}
	admins := "S-1-5-32-544"
	l, err := OpenLocal(LocalConfig{Dir: shortDir(t), Group: admins, Handler: newRecorder(), CheckFolder: noCheck})
	if err != nil {
		t.Fatalf("group Administrators: %v", err)
	}
	_ = l.Close(t.Context())
	if _, err := os.Lstat(l.Path()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the file pipe stays after Close: %v", err)
	}
}

func TestPipeNameTaken(t *testing.T) {
	a, err := newPipeAcceptor(selfSID(t).String(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer a.close()
	b := &pipeAcceptor{name: a.name, sa: a.sa, owner: a.owner, dacl: a.dacl}
	if _, err := b.create(true); err == nil {
		t.Errorf("a second first instance of a name in use was created")
	}
	other := &pipeAcceptor{name: a.name, sa: a.sa, owner: a.owner, dacl: "(A;;FA;;;WD)"}
	if _, err := other.create(false); err == nil || !strings.Contains(err.Error(), "access list") {
		t.Errorf("an instance with another access list passed: %v", err)
	}
}
