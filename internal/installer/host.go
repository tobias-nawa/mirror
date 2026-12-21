// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package installer

import (
	"errors"
	"fmt"
	"io"
	"slices"
)

// Host is the machine the installer works on. The plans read it to skip what is in place, and Apply changes it.
// Tests use a fake; the real host works below a root folder, so a test can run every step in a temporary folder.
type Host interface {
	// Exists reports whether a file or a folder exists at the path, without following a final link.
	Exists(path string) (bool, error)
	// ReadFile reads a file of at most limit bytes.
	ReadFile(path string, limit int64) ([]byte, error)
	// SameFile reports whether the file dst has the content of the program src.
	SameFile(src, dst string) (bool, error)
	// UserExists and GroupExists look up an account of the system by name.
	UserExists(name string) (bool, error)
	GroupExists(name string) (bool, error)
	// InGroup reports whether the user is a member of the group.
	InGroup(user, group string) (bool, error)
	// FreeID returns the highest number from hi down to lo that is neither a user id nor a group id.
	FreeID(lo, hi int) (int, error)
	// FindTool returns the first of the absolute paths that is a program owned by root that only root can change.
	FindTool(candidates ...string) (string, error)
	// UserInfo reads the id and the login shell of a local account of Linux.
	UserInfo(name string) (UserInfo, error)
	// ServiceConfig reads the definition of a registered Windows service; nil means that no service has the name.
	ServiceConfig(name string) (*ServiceConfig, error)
	// CheckExisting refuses a file or a folder that is in place and that another account than root, the service
	// account, or on Windows SYSTEM, Administrators, and TrustedInstaller owns or may change: the installer keeps
	// it, and the service would trust it. It refuses a link, and on Windows a junction or another reparse point at
	// the path or a parent. A key must be a file of keySize bytes that only the service account owns.
	CheckExisting(s Step) error

	// MakeDir, WriteFile, CreateKey, and CopyBinary create what their step names, with its owner and rights.
	MakeDir(s Step) error
	WriteFile(s Step) error
	CreateKey(s Step) error
	CopyBinary(s Step) error
	// Run runs the program of argv[0] with the arguments that follow, without a shell.
	Run(argv []string) error
	// Service creates, starts, stops, or deletes the Windows service.
	Service(s Step) error
	// Move makes the renames of Swap and SwapBack.
	Move(s Step) error
	// Remove deletes one file; a missing file is fine. RemoveAll deletes a folder with everything in it.
	Remove(path string) error
	RemoveAll(path string) error
}

// Apply makes the changes of the plan in order and prints each one to w as it is done. It stops at the first step
// that fails: every step checks what is in place, so the same command can run again after the cause is fixed.
func (p Plan) Apply(h Host, w io.Writer) error {
	for _, s := range p.Steps {
		if s.Keep != "" {
			continue
		}
		if err := apply(h, s); err != nil {
			return fmt.Errorf("%s: %w", s.String(), err)
		}
		fmt.Fprintln(w, "done: "+s.String())
	}
	return nil
}

func apply(h Host, s Step) error {
	switch s.Kind {
	case MakeDir:
		return h.MakeDir(s)
	case WriteFile:
		return h.WriteFile(s)
	case CreateKey:
		return h.CreateKey(s)
	case CopyBinary:
		return h.CopyBinary(s)
	case Run:
		return runStep(h, s)
	case CreateService, StartService, StopService, DeleteService:
		return h.Service(s)
	case Remove:
		return h.Remove(s.Path)
	case RemoveAll:
		return h.RemoveAll(s.Path)
	case Swap, SwapBack:
		return h.Move(s)
	}
	return fmt.Errorf("unknown step %d", s.Kind)
}

// runStep runs the program of a step and reads its exit code with AllowExit, AnyExit, and WantFail.
func runStep(h Host, s Step) error {
	err := h.Run(s.Argv)
	var exit *ExitError
	switch {
	case errors.As(err, &exit) && (s.WantFail || s.AnyExit || slices.Contains(s.AllowExit, exit.Code)):
		return nil
	case err == nil && s.WantFail:
		return errStillThere
	}
	return err
}

// ServiceConfig is the definition of a registered Windows service, as the service manager reports it.
type ServiceConfig struct {
	// Command is the program and its arguments, quoted as the service manager stores them.
	Command string
	Account string
	// UnrestrictedSID reports a service SID of the type SERVICE_SID_TYPE_UNRESTRICTED.
	UnrestrictedSID bool
}

// UserInfo is the part of a local account of Linux that the installer checks before the service runs as it.
type UserInfo struct {
	UID   int
	Shell string
}

// errStillThere is a check of WantFail that found what must be gone.
var errStillThere = errors.New("it is still in place; nothing after this step was changed")

// ExitError is a program that ended with an exit code other than 0.
type ExitError struct {
	Program string
	Code    int
	// Output is the end of what the program wrote, with control characters replaced.
	Output string
}

func (e *ExitError) Error() string {
	msg := fmt.Sprintf("%s ended with exit code %d", e.Program, e.Code)
	if e.Output != "" {
		msg += ": " + e.Output
	}
	return msg
}
