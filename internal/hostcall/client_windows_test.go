// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build windows

package hostcall

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// fakePipe creates a pipe with instances instances, owned by this account, writes its name to the file pipe in dir,
// and answers every client with frames. It returns the name.
func fakePipe(t *testing.T, dir string, instances uint32, frames ...any) string {
	t.Helper()
	var b [16]byte
	_, _ = rand.Read(b[:])
	name := `\\.\pipe\mirror-` + hex.EncodeToString(b[:])
	self := selfSID(t).String()
	sd, err := windows.SecurityDescriptorFromString(fmt.Sprintf("O:%sD:P(A;;FA;;;%s)", self, self))
	if err != nil {
		t.Fatal(err)
	}
	sa := &windows.SecurityAttributes{Length: uint32(reflect.TypeFor[windows.SecurityAttributes]().Size()),
		SecurityDescriptor: sd}
	p, _ := windows.UTF16PtrFromString(name)
	var handles []windows.Handle
	for range instances {
		h, err := windows.CreateNamedPipe(p, windows.PIPE_ACCESS_DUPLEX, windows.PIPE_TYPE_BYTE|windows.PIPE_WAIT|
			windows.PIPE_REJECT_REMOTE_CLIENTS, instances, 4096, 4096, 0, sa)
		if err != nil {
			t.Fatal(err)
		}
		handles = append(handles, h)
	}
	for _, h := range handles {
		go servePipe(h, name, frames)
	}
	if err := os.WriteFile(filepath.Join(dir, PipeFile), []byte(name), 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

// servePipe answers one client after the other on the instance h, as the server does: after a client is gone, it
// disconnects the instance, which is then free for the next client.
func servePipe(h windows.Handle, name string, frames []any) {
	f := os.NewFile(uintptr(h), name)
	defer f.Close()
	for {
		err := windows.ConnectNamedPipe(h, nil)
		if err != nil && !errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
			return
		}
		if _, err := ReadFrame(f, MaxRequest); err == nil {
			for _, fr := range frames {
				_ = WriteFrame(f, fr, MaxAnswer)
			}
			// Keep the instance until the client is done, so a second client finds it busy.
			_, _ = f.Read(make([]byte, 1))
		}
		if windows.DisconnectNamedPipe(h) != nil {
			return
		}
	}
}

func call(c *Client) (int, []string, error) {
	var items []string
	exit, err := c.Call(context.Background(), CallStatus, nil, false, func(raw json.RawMessage) error {
		items = append(items, string(raw))
		return nil
	})
	return exit, items, err
}

func TestPipeClientCall(t *testing.T) {
	dir := safeDir(t, serverCheck)
	item, _ := ItemFrame(Status{Node: "n1"})
	fakePipe(t, dir, 1, item, EndFrame(0, nil))
	exit, items, err := call(&Client{Dir: dir, Configured: true, Version: testVersion})
	if exit != 0 || len(items) != 1 || err != nil {
		t.Errorf("Call = %d, %v, %v", exit, items, err)
	}
}

func TestPipeClientBusy(t *testing.T) {
	dir := safeDir(t, serverCheck)
	fakePipe(t, dir, 1, EndFrame(0, nil))
	name, _ := readPipeName(filepath.Join(dir, PipeFile))
	h, err := openPipe(name)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = openPipeWithin(name, 200*time.Millisecond)
	if !errors.Is(err, errBusy) || time.Since(start) < 200*time.Millisecond {
		t.Fatalf("open while busy = %v after %v", err, time.Since(start))
	}
	if Exit(err) != ExitFail || !strings.Contains(err.Error(), "mirror is busy, try again") {
		t.Errorf("busy error = %v", err)
	}
	// The instance becomes free while the client waits: a later try opens it.
	time.AfterFunc(300*time.Millisecond, func() { _ = windows.CloseHandle(h) })
	exit, _, err := call(&Client{Dir: dir, Configured: true})
	if err != nil || exit != 0 {
		t.Errorf("Call after the instance became free = %d, %v", exit, err)
	}
}

func TestPipeClientNoFile(t *testing.T) {
	dir := safeDir(t, serverCheck)
	if _, _, err := call(&Client{Dir: dir, Configured: true}); Exit(err) != ExitNotRunning {
		t.Errorf("Call = %v", err)
	}
}

func TestPipeClientNoPipe(t *testing.T) {
	dir := safeDir(t, serverCheck)
	name := `\\.\pipe\mirror-` + strings.Repeat("0", 32)
	if err := os.WriteFile(filepath.Join(dir, PipeFile), []byte(name), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := call(&Client{Dir: dir, Configured: true}); Exit(err) != ExitNotRunning {
		t.Errorf("Call = %v", err)
	}
}

func TestPipeClientAnotherName(t *testing.T) {
	dir := safeDir(t, serverCheck)
	if err := os.WriteFile(filepath.Join(dir, PipeFile), []byte(`\\server\pipe\x`), 0o600); err != nil {
		t.Fatal(err)
	}
	var re *RefusedError
	if _, _, err := call(&Client{Dir: dir, Configured: true}); !errors.As(err, &re) {
		t.Errorf("Call = %v", err)
	}
}

func TestPipeClientFolderThatNamesEveryone(t *testing.T) {
	base := safeDir(t, serverCheck)
	dir := filepath.Join(base, "open")
	if err := mkPrivate(t, dir, "(A;OICI;FR;;;WD)"); err != nil {
		t.Fatal(err)
	}
	if err := CheckServerFolder(dir, ""); err == nil || !strings.Contains(err.Error(), "gives rights to") {
		t.Errorf("CheckServerFolder = %v", err)
	}
}

func TestPipeClientParentThatEveryoneCanChange(t *testing.T) {
	// 0x40 is FILE_DELETE_CHILD, 0x10000 DELETE: each lets Everyone replace the socket folder.
	for _, mask := range []string{"0x40", "0x10000"} {
		base := safeDir(t, serverCheck)
		parent := filepath.Join(base, "p")
		if err := mkPrivate(t, parent, "(A;;"+mask+";;;WD)"); err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(parent, "run")
		if err := mkPrivate(t, dir, ""); err != nil {
			t.Fatal(err)
		}
		if err := CheckServerFolder(dir, ""); err == nil || !strings.Contains(err.Error(), "can be changed by") {
			t.Errorf("%s for Everyone on a parent: CheckServerFolder = %v", mask, err)
		}
	}
}

func TestPipeClientFolderOfAnotherOwner(t *testing.T) {
	dir := safeDir(t, serverCheck)
	system, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	_, err := checkTree(dir, winRule{owners: []*windows.SID{system}, parentOwners: []*windows.SID{selfSID(t)}})
	if err == nil || !strings.Contains(err.Error(), "belongs to") {
		t.Errorf("checkTree = %v", err)
	}
}

func TestPipeClientLink(t *testing.T) {
	base := safeDir(t, serverCheck)
	target := filepath.Join(base, "target")
	if err := mkPrivate(t, target, ""); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("this account cannot create a symbolic link: %v", err)
	}
	if err := CheckServerFolder(link, ""); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("CheckServerFolder = %v", err)
	}
}

func TestPipeClientPipeOfAnotherOwner(t *testing.T) {
	dir := safeDir(t, serverCheck)
	name := fakePipe(t, dir, 1, EndFrame(0, nil))
	h, err := openPipe(name)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	system, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err := checkPipeOwner(h, system); err == nil || !strings.Contains(err.Error(), "the pipe belongs to") {
		t.Errorf("checkPipeOwner = %v", err)
	}
}

func TestPipeClientUnknownGroup(t *testing.T) {
	if _, err := groupSID("no-such-group-of-mirror"); err == nil {
		t.Errorf("an unknown group resolved")
	}
	if sid, err := groupSID("S-1-5-32-544"); err != nil || !sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		t.Errorf("groupSID = %v, %v", sid, err)
	}
}
