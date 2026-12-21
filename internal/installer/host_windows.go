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
	"golang.org/x/sys/windows/svc"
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

// CreateKey implements Host: NewKey writes the key for the installer, and the list of the step then replaces its
// owner and its list, with inheritance from the folder off.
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
	return windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|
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

// CheckExisting implements Host with CheckSDDL: the owner and every account that may change the object must be
// SYSTEM, Administrators, TrustedInstaller, or the service account.
func (h *OSHost) CheckExisting(s Step) error {
	if s.ACL == nil {
		return nil
	}
	sd, err := windows.GetNamedSecurityInfo(h.real(s.Path), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	trusted := map[string]bool{"SY": true, "BA": true, "S-1-5-18": true, "S-1-5-32-544": true}
	if sid, err := sidOf(windowsUser); err == nil {
		trusted[sid] = true
	}
	return CheckSDDL(sd.String(), func(sid string) bool { return trusted[sid] })
}

// ServiceExists implements Host. It asks the service manager with the right to connect only, so a dry run works
// without elevation.
func (h *OSHost) ServiceExists(name string) (bool, error) {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false, fmt.Errorf("cannot ask the service manager: %w", err)
	}
	defer windows.CloseServiceHandle(m)
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return false, err
	}
	s, err := windows.OpenService(m, n, windows.SERVICE_QUERY_STATUS)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, windows.CloseServiceHandle(s)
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
		return srv.Delete()
	}
	return fmt.Errorf("unknown service step %d", s.Kind)
}

// createService registers the service with its virtual account, an unrestricted service SID, an automatic start,
// and a restart 5 seconds after a failure.
func createService(m *mgr.Mgr, s Step) error {
	d := s.Service
	srv, err := m.CreateService(d.Name, s.Path, mgr.Config{DisplayName: d.Display, Description: d.Description,
		StartType: mgr.StartAutomatic, ServiceStartName: d.Account, SidType: windows.SERVICE_SID_TYPE_UNRESTRICTED,
		ErrorControl: mgr.ErrorNormal}, d.Args...)
	if err != nil {
		return err
	}
	defer srv.Close()
	restart := mgr.RecoveryAction{Type: mgr.ServiceRestart, Delay: 5 * time.Second}
	// The count of failures resets after a day without one (resetPeriod in seconds).
	return srv.SetRecoveryActions([]mgr.RecoveryAction{restart, restart, restart}, 24*60*60)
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
