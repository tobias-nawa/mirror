// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package installer

import (
	"fmt"
	"io"
	"io/fs"
	"strings"
	"time"
)

// Kind is what a step does.
type Kind int

// The kinds of steps. Each one is a single change that a dry run prints and Apply makes.
const (
	// MakeDir creates a folder with an owner and rights.
	MakeDir Kind = iota + 1
	// WriteFile creates a file with fixed content; it never overwrites one.
	WriteFile
	// CreateKey creates the database key file.
	CreateKey
	// CopyBinary copies the running program to its place.
	CopyBinary
	// Run runs a program of the system with a fixed argument list.
	Run
	// CreateService registers the Windows service; StartService, StopService, and DeleteService act on it.
	CreateService
	StartService
	StopService
	DeleteService
	// Remove deletes one file; RemoveAll deletes a folder and everything in it.
	Remove
	RemoveAll
	// Swap moves the program at Path aside to Aside and the new program at Src into its place; SwapBack moves the
	// program at Src back to Path (mirror update).
	Swap
	SwapBack
)

// Step is one change. Path is the path on the target system; the host maps it below its root in tests.
type Step struct {
	Kind Kind
	Path string
	// Mode is the file mode on Linux and macOS.
	Mode fs.FileMode
	// Owner and Group name the accounts on Linux and macOS. Empty means the account that runs the installer.
	Owner, Group string
	// ACL is the owner and the access list on Windows.
	ACL *ACL
	// Data is the content of WriteFile.
	Data []byte
	// Show prints Data in a dry run: the service definitions, so the operator reads what the service may do.
	Show bool
	// Src is the program that CopyBinary copies, or the program that Swap and SwapBack move to Path.
	Src string
	// Aside is where Swap keeps the program it replaces.
	Aside string
	// Argv is the program and its arguments for Run. The program is an absolute path, and no element is passed
	// to a shell.
	Argv []string
	// AllowExit are exit codes of Run that count as done. AnyExit counts every exit code as done: a stop before a
	// start, whose own failure the start reports.
	AllowExit []int
	AnyExit   bool
	// WantFail makes Run a check that passes only when the program ends with an exit code other than 0, such as a
	// query for a daemon that must be gone; an exit code of 0 stops the plan.
	WantFail bool
	// Blob makes CreateKey write the key of encrypted blobs instead of the database key.
	Blob bool
	// Service describes the Windows service of CreateService.
	Service *Service
	// Note says what the step is for, in a few words.
	Note string
	// Keep is set when the change is in place already; the step is printed and skipped.
	Keep string
}

// Service is the definition of the Windows service.
type Service struct {
	Name, Display, Description, Account string
	// Args are the arguments after the program, such as serve and --config.
	Args     []string
	Recovery Recovery
}

// Recovery is what the service manager does when the service fails: Restarts restarts, each Delay after the
// failure; the count starts again after Reset without one.
type Recovery struct {
	Restarts     int
	Delay, Reset time.Duration
	// OnExitCode counts an end with an exit code other than 0 as a failure. Without it the service manager of
	// Windows restarts a service only when its process ends without reporting the state stopped
	// (https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_failure_actions_flag).
	OnExitCode bool
}

// ACL is the owner and the access list of a file or a folder on Windows. The accounts are names that the host
// resolves to SIDs: SYSTEM, Administrators, a group, or the service account.
type ACL struct {
	Owner string
	Full  []string
	Read  []string
	// Inherit applies Full to the files and folders that are created below a folder. Read is never inherited: an
	// operator reads the socket folder, not the database.
	Inherit bool
}

// Well-known accounts of Windows by their SDDL aliases
// (https://learn.microsoft.com/en-us/windows/win32/secauthz/sid-strings).
const (
	accountSystem = "SYSTEM"
	accountAdmins = "Administrators"
)

// SDDL returns the security descriptor of the list as SDDL text. sid resolves an account name to its SID string;
// SYSTEM and Administrators use their aliases. "P" protects the list, so nothing is inherited from the parent folder.
func (a ACL) SDDL(sid func(string) (string, error)) (string, error) {
	name := func(account string) (string, error) {
		switch account {
		case accountSystem:
			return "SY", nil
		case accountAdmins:
			return "BA", nil
		}
		return sid(account)
	}
	owner, err := name(a.Owner)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("O:" + owner + "D:P")
	inherit := ""
	if a.Inherit {
		inherit = "OICI"
	}
	for _, e := range []struct {
		accounts []string
		rights   string
		flags    string
	}{{a.Full, "FA", inherit}, {a.Read, "FR", ""}} {
		for _, acc := range e.accounts {
			s, err := name(acc)
			if err != nil {
				return "", err
			}
			fmt.Fprintf(&b, "(A;%s;%s;;;%s)", e.flags, e.rights, s)
		}
	}
	return b.String(), nil
}

// pathVerbs are the words of the steps that name only a path.
var pathVerbs = map[Kind]string{StartService: "start service  ", StopService: "stop service   ",
	DeleteService: "delete service ", Remove: "remove file    "}

// String describes the step in one line, in the words of the dry run.
func (s Step) String() string {
	var line string
	switch s.Kind {
	case MakeDir:
		line = "create folder  " + s.Path + s.rights()
	case WriteFile:
		line = "write file     " + s.Path + s.rights()
	case CreateKey:
		line = "create key     " + s.Path + s.rights() + ", a new random key"
		if s.Blob {
			line += " for the cached files of upstreams with credentials"
		}
	case CopyBinary:
		line = "copy program   " + s.Src + " -> " + s.Path + s.rights()
	case Run:
		line = "run            " + quoteArgs(s.Argv)
	case CreateService:
		line = fmt.Sprintf("create service %s, account %s, start automatic: %s", s.Service.Name, s.Service.Account,
			quoteArgs(append([]string{s.Path}, s.Service.Args...)))
	case StartService, StopService, DeleteService, Remove:
		line = pathVerbs[s.Kind] + s.Path
	case RemoveAll:
		line = "remove folder  " + s.Path + " and everything in it"
	case Swap:
		line = "swap program   " + s.Path + " -> " + s.Aside + ", " + s.Src + " -> " + s.Path
	case SwapBack:
		line = "move program   " + s.Src + " -> " + s.Path
	default:
		line = fmt.Sprintf("unknown step %d", s.Kind)
	}
	if s.Note != "" {
		line += "  (" + s.Note + ")"
	}
	if s.Keep != "" {
		line = "keep: " + line + ": " + s.Keep
	}
	return line
}

// rights describes the owner and the rights of a file or a folder.
func (s Step) rights() string {
	if s.ACL != nil {
		r := ", owner " + s.ACL.Owner + ", full control " + strings.Join(s.ACL.Full, ", ")
		if s.ACL.Inherit {
			r += " (also below)"
		}
		if len(s.ACL.Read) > 0 {
			r += ", read " + strings.Join(s.ACL.Read, ", ")
		}
		return r + ", nothing inherited from the parent"
	}
	if s.Mode == 0 {
		return ""
	}
	owner := s.Owner
	if owner == "" {
		owner = "you"
	}
	if s.Group != "" {
		owner += ":" + s.Group
	}
	return fmt.Sprintf(", mode %04o, owner %s", uint32(s.Mode.Perm()), owner)
}

// quoteArgs writes an argument list as a person would type it, quoting an argument with a space.
func quoteArgs(argv []string) string {
	parts := make([]string, len(argv))
	for i, a := range argv {
		if a == "" || strings.ContainsAny(a, " \t\"'") {
			a = `"` + strings.ReplaceAll(a, `"`, `\"`) + `"`
		}
		parts[i] = a
	}
	return strings.Join(parts, " ")
}

// Plan is the list of steps of an installation or a removal.
type Plan struct {
	Mode  Mode
	Title string
	Steps []Step
	// Questions are the changes that need a yes from the operator before Apply runs: a new account, or data that
	// is deleted.
	Questions []string
	// Notes are printed after the steps: what the operator does next.
	Notes []string
}

// Print writes the plan as the dry run shows it.
func (p Plan) Print(w io.Writer) {
	fmt.Fprintf(w, "%s: %s\n\n", p.Title, p.Mode)
	for _, s := range p.Steps {
		fmt.Fprintln(w, "  "+s.String())
		if s.Show && s.Keep == "" {
			for _, line := range strings.Split(strings.TrimRight(string(s.Data), "\n"), "\n") {
				fmt.Fprintln(w, "      | "+line)
			}
		}
	}
	for _, q := range p.Questions {
		fmt.Fprintf(w, "\nAsks first: %s.\n", q)
	}
	if len(p.Notes) > 0 {
		fmt.Fprintln(w)
		for _, n := range p.Notes {
			fmt.Fprintln(w, n)
		}
	}
}

// Changes reports whether any step changes something.
func (p Plan) Changes() bool {
	for _, s := range p.Steps {
		if s.Keep == "" {
			return true
		}
	}
	return false
}
