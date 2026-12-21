// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package installer

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// The steps of `mirror update` that change the machine (docs/concepts/15-updates.md, mirror update). The package
// updater decides; this file holds the swap of the program, the restart, and the way back, with the same programs
// and fixed argument lists as the installation. The update adds no other way to restart a service.

// ErrNotInstalled is a running program that is not the program of an installation of mirror install.
var ErrNotInstalled = errors.New("was not installed by mirror install")

// Machine is the running system as the update sees it.
type Machine struct {
	GOOS  string
	Paths SystemPaths
	// Exe is the running program, links resolved.
	Exe string
	// Privileged is true for root on Linux and macOS and for an elevated administrator on Windows.
	Privileged bool
	Host       UpdateHost
}

// UpdateHost is the host of an update: a Host that also maps a path of a step to the path on disk, where the update
// reads and writes its own files.
type UpdateHost interface {
	Host
	Real(path string) string
}

// CurrentMachine reads the running system.
func CurrentMachine() (Machine, error) {
	paths, err := systemPaths()
	if err != nil {
		return Machine{}, err
	}
	exe, err := runningProgram()
	if err != nil {
		return Machine{}, err
	}
	return Machine{GOOS: runtime.GOOS, Paths: paths, Exe: exe, Privileged: privileged(),
		Host: NewOSHost(nil, runEnv())}, nil
}

// FindInstallation returns the layout whose program is the running program exe. A program anywhere else, such as
// one of a package manager or of a container image, was not installed by mirror install.
func FindInstallation(goos string, sys SystemPaths, exe string) (Layout, error) {
	var modes []Mode
	switch goos {
	case "linux":
		modes = []Mode{LinuxSystem, LinuxUser}
	case "darwin":
		modes = []Mode{Darwin}
	case "windows":
		modes = []Mode{Windows}
	}
	for _, m := range modes {
		l, err := NewLayout(m, sys)
		if err != nil {
			continue
		}
		if l.Binary == exe || (m == Windows && sameWindowsPath(l.Binary, exe)) {
			return l, nil
		}
	}
	return Layout{}, fmt.Errorf("%s %w", exe, ErrNotInstalled)
}

// Previous is the program of the old version after an update: mirror.previous, mirror.previous.exe on Windows.
func (l Layout) Previous() string {
	if l.Mode == Windows {
		return l.join(l.BinaryDir, "mirror.previous.exe")
	}
	return l.join(l.BinaryDir, "mirror.previous")
}

// Incoming is the new program while mirror update downloads and checks it, next to the installed program so that
// the swap is a rename within one folder.
func (l Layout) Incoming() string {
	if l.Mode == Windows {
		return l.join(l.BinaryDir, "mirror.new.exe")
	}
	return l.join(l.BinaryDir, "mirror.new")
}

// DataFile is a file in the data folder, such as the file that the new version reads at its start.
func (l Layout) DataFile(name string) string {
	return l.join(l.Data, name)
}

// ConfigFolderFile is a file next to the config file, such as the state of mirror update.
func (l Layout) ConfigFolderFile(name string) string {
	return l.join(l.ConfigDir, name)
}

// StatusArgv is the command that asks the running service for its state through the program in place: with
// --ready its exit code is 0 only when a mirror of the same version answers and serves.
func (l Layout) StatusArgv() []string {
	return []string{l.Binary, "status", "--config", l.Config, "--ready"}
}

// CheckDefinition refuses a service definition that is not, byte for byte, the one this program writes: the update
// replaces only a definition it knows.
func CheckDefinition(l Layout, h Host) error {
	if l.Mode == Windows {
		cfg, err := h.ServiceConfig(serviceName)
		if err != nil {
			return fmt.Errorf("cannot read the service %s: %w", serviceName, err)
		}
		want := windowsCommandLine([]string{l.Binary, "serve", "--config", l.Config})
		if cfg == nil || cfg.Command != want || !strings.EqualFold(cfg.Account, windowsUser) || !cfg.UnrestrictedSID {
			return fmt.Errorf("the service %s is not the one that mirror install defines; nothing was changed",
				serviceName)
		}
		return nil
	}
	want := map[Mode]func(Layout) string{LinuxSystem: systemUnit, LinuxUser: userUnit, Darwin: launchdPlist}[l.Mode]
	if want == nil {
		return fmt.Errorf("unknown installation mode %d", l.Mode)
	}
	got, err := h.ReadFile(l.Unit, maxUnitSize)
	if err != nil {
		return fmt.Errorf("cannot read the service definition %s: %w", l.Unit, err)
	}
	if string(got) != want(l) {
		return fmt.Errorf("the service definition %s differs from the one that mirror install writes; nothing "+
			"was changed", l.Unit)
	}
	return nil
}

// Update is an update in two parts. Swap removes the program of the update before and moves the old program aside
// and the checked file at Incoming into its place; the running service does not notice. Restart writes the file
// updated for the new version and restarts the service. Only a failure in Restart needs the way back.
type Update struct {
	Swap, Restart Plan
}

// UpdatePlan returns the update: the old program becomes Previous, the checked file at Incoming takes its place,
// and the file at updatedPath, next to the database, gets the content updated for the new version.
//
// TODO(#105): write the service definition of the new release when it differs; every release so far writes the
// one that CheckDefinition compares.
func UpdatePlan(l Layout, updatedPath string, updated []byte) Update {
	swap := []Step{
		{Kind: Remove, Path: l.Previous(), Note: "the program before the last update"},
		{Kind: Swap, Path: l.Binary, Src: l.Incoming(), Aside: l.Previous(), Note: "the old program stays"},
	}
	restart := []Step{
		{Kind: Remove, Path: updatedPath, Note: "left by an update that stopped"},
		updatedStep(l, updatedPath, updated),
	}
	return Update{Swap: Plan{Mode: l.Mode, Title: "mirror update, the swap", Steps: swap},
		Restart: Plan{Mode: l.Mode, Title: "mirror update, the restart", Steps: append(restart, restartSteps(l)...)}}
}

// updatedStep writes the file updated for the service account, which reads and removes it at its start.
func updatedStep(l Layout, path string, data []byte) Step {
	s := Step{Kind: WriteFile, Path: path, Data: data, Mode: modePrivate, Note: "the new version records the " +
		"update in the audit log"}
	switch l.Mode {
	case LinuxSystem:
		s.Owner, s.Group = linuxUser, linuxUser
	case Darwin:
		s.Owner, s.Group = darwinUser, darwinUser
	case Windows:
		s.ACL = &ACL{Owner: accountAdmins, Full: []string{accountSystem, accountAdmins, windowsUser}}
	}
	return s
}

// restartSteps restart the service with the program now in place.
func restartSteps(l Layout) []Step {
	switch l.Mode {
	case LinuxSystem:
		return []Step{{Kind: Run, Argv: []string{l.Tools["systemctl"], "restart", unitName}}}
	case LinuxUser:
		return []Step{{Kind: Run, Argv: []string{l.Tools["systemctl"], "--user", "restart", unitName}}}
	case Darwin:
		// kickstart -k stops the running daemon and starts it again (launchctl(1)).
		return []Step{{Kind: Run, Argv: []string{launchctl, "kickstart", "-k", "system/" + darwinLabel}}}
	}
	return []Step{{Kind: StopService, Path: serviceName}, {Kind: StartService, Path: serviceName}}
}

// StopPlan stops the service: the first step of the way back, before anything looks at the database.
func StopPlan(l Layout) Plan {
	return Plan{Mode: l.Mode, Title: "mirror update, stop", Steps: []Step{stopStep(l)}}
}

// BackPlan moves the old program back into place after StopPlan and removes the file at updatedPath. With start it
// starts the service again; without it the service stays stopped, as on a member of a cluster or when the database
// needs a restore first.
func BackPlan(l Layout, updatedPath string, start bool) Plan {
	steps := []Step{{Kind: SwapBack, Path: l.Binary, Src: l.Previous(), Note: "the program of the old version"},
		{Kind: Remove, Path: updatedPath, Note: "the old version records no update"}}
	if start {
		steps = append(steps, startStep(l))
	}
	return Plan{Mode: l.Mode, Title: "mirror update, the way back", Steps: steps}
}

func stopStep(l Layout) Step {
	switch l.Mode {
	case LinuxSystem:
		return Step{Kind: Run, Argv: []string{l.Tools["systemctl"], "stop", unitName}}
	case LinuxUser:
		return Step{Kind: Run, Argv: []string{l.Tools["systemctl"], "--user", "stop", unitName}}
	case Darwin:
		// bootout stops the daemon so that KeepAlive does not start it again; bootstrap loads it again.
		return Step{Kind: Run, Argv: []string{launchctl, "bootout", "system/" + darwinLabel}, AnyExit: true}
	}
	return Step{Kind: StopService, Path: serviceName}
}

func startStep(l Layout) Step {
	switch l.Mode {
	case LinuxSystem:
		return Step{Kind: Run, Argv: []string{l.Tools["systemctl"], "start", unitName}}
	case LinuxUser:
		return Step{Kind: Run, Argv: []string{l.Tools["systemctl"], "--user", "start", unitName}}
	case Darwin:
		return Step{Kind: Run, Argv: []string{launchctl, "bootstrap", "system", l.Unit}}
	}
	return Step{Kind: StartService, Path: serviceName}
}

// WithTools fills the paths of the programs that the update runs, found as the installation finds them.
func WithTools(l Layout, h Host) (Layout, error) {
	if l.Mode != LinuxSystem && l.Mode != LinuxUser {
		return l, nil
	}
	p, err := h.FindTool(toolSystemctl...)
	if err != nil {
		return l, fmt.Errorf("cannot find systemctl: %w", err)
	}
	tools := map[string]string{"systemctl": p}
	for k, v := range l.Tools {
		tools[k] = v
	}
	l.Tools = tools
	return l, nil
}

// Real returns the path of a step on disk: below Root in a test, the path itself on a real system.
func (h *OSHost) Real(p string) string { return h.real(p) }

// move renames the new program over the program in place and keeps the old one at prev. On Linux and macOS the old
// file gets a second name first, and the rename replaces the name of the program at once; the running service
// keeps the old file open. Windows renames a program file in use but does not replace it, so the program moves
// aside first (https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-updates); os.Rename calls
// MoveFileEx with MOVEFILE_REPLACE_EXISTING there.
func move(bin, incoming, prev string) error {
	if runtime.GOOS == "windows" {
		if err := os.Rename(bin, prev); err != nil {
			return err
		}
		if err := os.Rename(incoming, bin); err != nil {
			return errors.Join(err, os.Rename(prev, bin))
		}
		return nil
	}
	if err := os.Link(bin, prev); err != nil {
		return err
	}
	return os.Rename(incoming, bin)
}

// Move implements Host for Swap and SwapBack.
func (h *OSHost) Move(s Step) error {
	bin, src := h.real(s.Path), h.real(s.Src)
	if filepath.Dir(bin) != filepath.Dir(src) {
		return errors.New("the programs of a swap must be in one folder")
	}
	if s.Kind == SwapBack {
		return os.Rename(src, bin)
	}
	if aside := h.real(s.Aside); filepath.Dir(aside) == filepath.Dir(bin) {
		return move(bin, src, aside)
	}
	return errors.New("the programs of a swap must be in one folder")
}
