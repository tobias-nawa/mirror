// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build windows

package installer

import (
	"errors"
	"fmt"
	"os"
	"reflect"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

// stopWait bounds the wait for the service to stop. mirror serve stops within 10 seconds
// (docs/concepts/11-host-operation.md, Calls on the socket).
const stopWait = 30 * time.Second

// sidOf resolves an account name to its SID string.
func sidOf(name string) (string, error) {
	sid, _, _, err := windows.LookupSID("", name)
	if err != nil {
		return "", fmt.Errorf("account %s: %w", name, err)
	}
	return sid.String(), nil
}

// attributes builds the security attributes for a new file or folder from the list of the step, so the object has
// its list from the call that creates it and no other account can open it in between.
func attributes(acl *ACL) (*windows.SecurityAttributes, *windows.SECURITY_DESCRIPTOR, error) {
	sddl, err := acl.SDDL(sidOf)
	if err != nil {
		return nil, nil, err
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot build the access list: %w", err)
	}
	return &windows.SecurityAttributes{
		// The size of the structure, which the call checks. reflect reads it without package unsafe.
		Length:             uint32(reflect.TypeFor[windows.SecurityAttributes]().Size()),
		SecurityDescriptor: sd,
	}, sd, nil
}

// MakeDir implements Host. A folder without a list inherits the list of its parent.
func (h *OSHost) MakeDir(s Step) error {
	p := h.real(s.Path)
	if s.ACL == nil {
		return os.MkdirAll(p, 0o755)
	}
	sa, _, err := attributes(s.ACL)
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return err
	}
	return windows.CreateDirectory(name, sa)
}

// WriteFile implements Host. CREATE_NEW refuses a name that exists, and FILE_FLAG_OPEN_REPARSE_POINT keeps the call
// from following a link at the path.
func (h *OSHost) WriteFile(s Step) error {
	p := h.real(s.Path)
	var sa *windows.SecurityAttributes
	if s.ACL != nil {
		var err error
		if sa, _, err = attributes(s.ACL); err != nil {
			return err
		}
	}
	name, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return err
	}
	fh, err := windows.CreateFile(name, windows.GENERIC_WRITE, 0, sa, windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return &os.PathError{Op: "create", Path: p, Err: err}
	}
	f := os.NewFile(uintptr(fh), p)
	_, err = f.Write(s.Data)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return errors.Join(err, os.Remove(p))
	}
	return nil
}

// CreateKey implements Host: NewKey writes the key with a list for the installer alone, and the list of the step
// then replaces its owner and its list, with inheritance from the folder off. The list is set through a handle of the
// new file, opened without following a link, so a name that changed in between is never given the list.
func (h *OSHost) CreateKey(s Step) error {
	p := h.real(s.Path)
	if err := h.newKey(s)(p); err != nil {
		return err
	}
	if s.ACL == nil {
		return nil
	}
	_, sd, err := attributes(s.ACL)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return err
	}
	fh, err := windows.CreateFile(name, windows.READ_CONTROL|windows.WRITE_DAC|windows.WRITE_OWNER, 0, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return &os.PathError{Op: "open", Path: p, Err: err}
	}
	defer windows.CloseHandle(fh)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(fh, &info); err != nil {
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("the new key is a link")
	}
	return windows.SetSecurityInfo(fh, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, owner, nil, dacl, nil)
}

// CopyBinary implements Host: the program inherits the list of its folder.
func (h *OSHost) CopyBinary(s Step) error {
	return h.copyFile(s.Src, s.Path, func(*os.File) error { return nil })
}

// FindTool implements Host: the programs of Windows come from the system folder, which GetSystemDirectory names.
func (h *OSHost) FindTool(candidates ...string) (string, error) {
	for _, c := range candidates {
		if info, err := os.Stat(h.real(c)); err == nil && info.Mode().IsRegular() {
			return c, nil
		}
	}
	return "", fmt.Errorf("none of %v exists", candidates)
}

// trustedInstaller is the SID of NT SERVICE\TrustedInstaller, which owns the system folders
// (https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-identifiers).
const trustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

// CheckExisting implements Host with checkNoReparse and CheckSDDL: no part of the path is a junction or a link, and
// the owner and every account that may change the object are SYSTEM, Administrators, TrustedInstaller, or the
// service account where its step gives that account full control (serviceMayWrite). CREATOR OWNER counts as trusted: its entry gives rights only to the account that creates an
// object below, which needs a right to change the folder that this check already limits to the others.
func (h *OSHost) CheckExisting(s Step) error {
	p := h.real(s.Path)
	if err := checkNoReparse(p, fileAttributes); err != nil {
		return err
	}
	if s.Kind == CreateKey {
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if err := checkKeyFile(info.Mode(), info.Size()); err != nil {
			return err
		}
	}
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	trusted := map[string]bool{"SY": true, "BA": true, "S-1-5-18": true, "S-1-5-32-544": true,
		trustedInstaller: true, "CO": true, "S-1-3-0": true}
	if sid, err := sidOf(windowsUser); err == nil && serviceMayWrite(s) {
		trusted[sid] = true
	}
	return CheckSDDL(sd.String(), func(sid string) bool { return trusted[sid] })
}

// fileAttributes returns the attributes of a path; GetFileAttributes reports a link or a junction itself, not its
// target.
func fileAttributes(p string) (uint32, error) {
	n, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return 0, err
	}
	a, err := windows.GetFileAttributes(n)
	if err != nil {
		return 0, &os.PathError{Op: "attributes", Path: p, Err: err}
	}
	return a, nil
}

// UserInfo implements Host: Windows has no accounts of Linux.
func (h *OSHost) UserInfo(string) (UserInfo, error) { return UserInfo{}, errors.ErrUnsupported }

// ServiceConfig implements Host. It opens the service with the right to read its definition only, so a dry run
// works without elevation.
func (h *OSHost) ServiceConfig(name string) (*ServiceConfig, error) {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, fmt.Errorf("cannot ask the service manager: %w", err)
	}
	defer windows.CloseServiceHandle(m)
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	sh, err := windows.OpenService(m, n, windows.SERVICE_QUERY_CONFIG)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	srv := &mgr.Service{Name: name, Handle: sh}
	defer srv.Close()
	c, err := srv.Config()
	if err != nil {
		return nil, err
	}
	return &ServiceConfig{Command: c.BinaryPathName, Account: c.ServiceStartName,
		UnrestrictedSID: c.SidType == windows.SERVICE_SID_TYPE_UNRESTRICTED}, nil
}

// Service implements Host with the service manager.
func (h *OSHost) Service(s Step) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("cannot connect to the service manager: %w", err)
	}
	defer m.Disconnect()
	if s.Kind == CreateService {
		return createService(m, s)
	}
	srv, err := m.OpenService(s.Path)
	if err != nil {
		return err
	}
	defer srv.Close()
	switch s.Kind {
	case StartService:
		// A second run of the installer finds the service running, which is the state it asks for.
		if err := srv.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
			return err
		}
		return nil
	case StopService:
		return stopService(srv)
	case DeleteService:
		if err := srv.Delete(); err != nil {
			return err
		}
		if err := eventlog.Remove(s.Path); err != nil && !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return fmt.Errorf("cannot remove the source of the event log: %w", err)
		}
		return nil
	}
	return fmt.Errorf("unknown service step %d", s.Kind)
}

// createService registers the service with its virtual account, an unrestricted service SID, an automatic start,
// and the restarts of its Recovery, and the source of the event log that mirror serve writes to.
func createService(m *mgr.Mgr, s Step) error {
	d := s.Service
	srv, err := m.CreateService(d.Name, s.Path, mgr.Config{DisplayName: d.Display, Description: d.Description,
		StartType: mgr.StartAutomatic, ServiceStartName: d.Account, SidType: windows.SERVICE_SID_TYPE_UNRESTRICTED,
		ErrorControl: mgr.ErrorNormal}, d.Args...)
	if err != nil {
		return err
	}
	defer srv.Close()
	if r := d.Recovery; r.Restarts > 0 {
		actions := make([]mgr.RecoveryAction, r.Restarts)
		for i := range actions {
			actions[i] = mgr.RecoveryAction{Type: mgr.ServiceRestart, Delay: r.Delay}
		}
		if err := srv.SetRecoveryActions(actions, uint32(r.Reset/time.Second)); err != nil {
			return err
		}
		if err := srv.SetRecoveryActionsOnNonCrashFailures(r.OnExitCode); err != nil {
			return err
		}
	}
	return addEventSource(d.Name)
}

// eventSourceKey is the registry key of the sources of the log Application (eventlog.Install).
const eventSourceKey = `SYSTEM\CurrentControlSet\Services\EventLog\Application`

// addEventSource registers the source of the event log with the messages of EventCreate.exe, which show the text
// of an entry as it is (eventlog.InstallAsEventCreate). A source of that name in place stays: only an administrator
// writes below the key.
func addEventSource(name string) error {
	err := eventlog.InstallAsEventCreate(name, eventlog.Error|eventlog.Warning|eventlog.Info)
	if err == nil {
		return nil
	}
	k, kerr := registry.OpenKey(registry.LOCAL_MACHINE, eventSourceKey+`\`+name, registry.QUERY_VALUE)
	if kerr != nil {
		return fmt.Errorf("cannot add the source of the event log: %w", err)
	}
	return k.Close()
}

// stopService asks the service to stop and waits until it has.
func stopService(srv *mgr.Service) error {
	st, err := srv.Control(svc.Stop)
	if errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return nil
	}
	if err != nil {
		return err
	}
	for end := time.Now().Add(stopWait); st.State != svc.Stopped; {
		if time.Now().After(end) {
			return errors.New("the service did not stop within 30 seconds")
		}
		time.Sleep(300 * time.Millisecond)
		if st, err = srv.Query(); err != nil {
			return err
		}
	}
	return nil
}
