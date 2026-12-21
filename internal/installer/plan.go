// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package installer

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
)

// Options are the inputs of an installation that come from the running program.
type Options struct {
	// Executable is the path of the running program, which the installer copies.
	Executable string
	// DefaultConfig is the commented default config file of `mirror config init`.
	DefaultConfig string
}

// maxUnitSize bounds the read of an existing service definition: the installer writes a few kilobytes.
const maxUnitSize = 64 << 10

// Install returns the plan that sets mirror up in the layout. It reads the host to keep what is in place, and it
// refuses to replace a program or a service definition that differs from its own.
func Install(l Layout, h Host, o Options) (Plan, error) {
	b := &builder{h: h, l: l}
	switch l.Mode {
	case LinuxSystem:
		b.systemdSystem(o)
	case LinuxUser:
		b.systemdUser(o)
	case Darwin:
		b.launchd(o)
	case Windows:
		b.windows(o)
	default:
		return Plan{}, fmt.Errorf("unknown installation mode %d", l.Mode)
	}
	if b.err != nil {
		return Plan{}, b.err
	}
	return Plan{Mode: l.Mode, Title: "mirror install", Steps: b.steps, Questions: b.questions, Notes: b.notes}, nil
}

// Uninstall returns the plan that removes the service and the program. The config file, the key, the data, and the
// accounts stay unless purge is set: a removal by mistake must not lose the database.
func Uninstall(l Layout, h Host, purge bool, running string) (Plan, error) {
	b := &builder{h: h, l: l}
	switch l.Mode {
	case LinuxSystem, LinuxUser:
		b.systemdRemove(purge)
	case Darwin:
		b.launchdRemove(purge)
	case Windows:
		b.windowsRemove(purge, running)
	default:
		return Plan{}, fmt.Errorf("unknown installation mode %d", l.Mode)
	}
	if b.err != nil {
		return Plan{}, b.err
	}
	if purge && b.purging {
		what := "delete " + l.ConfigDir + " and " + l.Data + " with the database, its key, the config file, and " +
			"the cache"
		if l.Mode != LinuxUser {
			what += ", and the accounts and groups of mirror"
		}
		b.questions = append(b.questions, what+"; this cannot be undone")
	} else if !purge {
		accounts := ", and the accounts"
		if l.Mode == LinuxUser {
			accounts = ""
		}
		b.notes = append(b.notes, "Kept: "+l.ConfigDir+" (config file and database key), "+l.Data+
			" (database and cache)"+accounts+". mirror uninstall --purge deletes them.")
	}
	return Plan{Mode: l.Mode, Title: "mirror uninstall", Steps: b.steps, Questions: b.questions, Notes: b.notes}, nil
}

// builder collects the steps of a plan. The first error stops it; later calls do nothing.
type builder struct {
	h         Host
	l         Layout
	steps     []Step
	questions []string
	notes     []string
	err       error
	// purging is set by a step that deletes data or an account: the removal asks first.
	purging bool
}

func (b *builder) fail(err error) {
	if b.err == nil {
		b.err = err
	}
}

func (b *builder) exists(path string) bool {
	if b.err != nil {
		return false
	}
	ok, err := b.h.Exists(path)
	if err != nil {
		b.fail(fmt.Errorf("cannot read %s: %w", path, err))
	}
	return ok
}

// add appends a step that is skipped with the reason keep when keep is not empty.
func (b *builder) add(s Step, keep string) {
	if b.err == nil {
		s.Keep = keep
		b.steps = append(b.steps, s)
	}
}

// dir creates a folder unless it exists. An existing folder keeps its rights: mirror serve checks them at the start
// and names the fix.
func (b *builder) dir(s Step) {
	s.Kind = MakeDir
	keep := ""
	if b.exists(s.Path) {
		keep = "exists"
		b.checkExisting(s)
	}
	b.add(s, keep)
}

// checkExisting refuses a file or a folder in place that another account could have put there or may change.
func (b *builder) checkExisting(s Step) {
	if b.err != nil {
		return
	}
	if err := b.h.CheckExisting(s); err != nil {
		b.fail(fmt.Errorf("%s exists and is not safe to keep: %w", s.Path, err))
	}
}

// file writes a file unless it exists. A config file that exists stays, because the operator may have changed it;
// a service definition that differs from the one of this program is refused, so the installer never runs a service
// it did not write.
func (b *builder) file(s Step, keepChanged bool) {
	s.Kind = WriteFile
	if !b.exists(s.Path) {
		b.add(s, "")
		return
	}
	if keepChanged {
		b.checkExisting(s)
		b.add(s, "exists; the installer never overwrites a config file")
		return
	}
	old, err := b.h.ReadFile(s.Path, maxUnitSize)
	switch {
	case err != nil:
		b.fail(fmt.Errorf("cannot read %s: %w", s.Path, err))
	case !bytes.Equal(old, s.Data):
		b.fail(fmt.Errorf("%s exists and differs from the file this installer writes. Run mirror uninstall "+
			"with the program that installed it, then install again", s.Path))
	default:
		b.checkExisting(s)
		b.add(s, "exists with this content")
	}
}

// key creates the database key unless it exists: a new key could not read the database of the old one. A key in
// place must be whole and belong to the service account, which CheckExisting checks.
func (b *builder) key(s Step) {
	s.Kind = CreateKey
	keep := ""
	if b.exists(s.Path) {
		keep = "exists; a new key could not read the database"
		b.checkExisting(s)
	}
	b.add(s, keep)
}

// binary copies the running program unless the same program is in place. Another program at the path is refused:
// replacing it is an update, which a person runs with mirror update (decision 0031).
func (b *builder) binary(s Step) {
	s.Kind = CopyBinary
	if !b.exists(s.Path) {
		b.add(s, "")
		return
	}
	same, err := b.h.SameFile(s.Src, s.Path)
	switch {
	case err != nil:
		b.fail(fmt.Errorf("cannot compare %s with the running program: %w", s.Path, err))
	case !same:
		b.fail(fmt.Errorf("%s exists and is another program. Remove it, or run mirror uninstall with that "+
			"program first", s.Path))
	default:
		b.add(s, "the same program is in place")
	}
}

func (b *builder) run(note string, argv ...string) {
	b.add(Step{Kind: Run, Argv: argv, Note: note}, "")
}

// remove deletes a file when it exists.
func (b *builder) remove(path string) {
	keep := ""
	if !b.exists(path) {
		keep = "not there"
	}
	b.add(Step{Kind: Remove, Path: path}, keep)
}

// removeAll deletes a folder when it exists.
func (b *builder) removeAll(path string) {
	keep := ""
	if !b.exists(path) {
		keep = "not there"
	} else {
		b.purging = true
	}
	b.add(Step{Kind: RemoveAll, Path: path}, keep)
}

// deleteAccount runs a program that deletes an account or a group, which the removal asks for first.
func (b *builder) deleteAccount(note string, argv ...string) {
	b.purging = true
	b.run(note, argv...)
}

// tool finds a program of the system among absolute paths; the result goes into the argument lists.
func (b *builder) tool(candidates ...string) string {
	if b.err != nil {
		return candidates[0]
	}
	p, err := b.h.FindTool(candidates...)
	if err != nil {
		b.fail(err)
		return candidates[0]
	}
	return p
}

func (b *builder) userExists(name string) bool {
	if b.err != nil {
		return false
	}
	ok, err := b.h.UserExists(name)
	if err != nil {
		b.fail(fmt.Errorf("cannot look up the user %s: %w", name, err))
	}
	return ok
}

func (b *builder) groupExists(name string) bool {
	if b.err != nil {
		return false
	}
	ok, err := b.h.GroupExists(name)
	if err != nil {
		b.fail(fmt.Errorf("cannot look up the group %s: %w", name, err))
	}
	return ok
}

func (b *builder) inGroup(user, group string) bool {
	if b.err != nil {
		return false
	}
	ok, err := b.h.InGroup(user, group)
	if err != nil {
		b.fail(fmt.Errorf("cannot read the groups of %s: %w", user, err))
	}
	return ok
}

// errNoID means that every number of the range is taken.
var errNoID = errors.New("no free user and group id")

// Modes of the files and folders on Linux and macOS.
const (
	modeProgram fs.FileMode = 0o755
	modePublic  fs.FileMode = 0o644
	modeShared  fs.FileMode = 0o640
	modePrivate fs.FileMode = 0o600
	modeDir     fs.FileMode = 0o755
	modeDirPriv fs.FileMode = 0o700
	modeDirOps  fs.FileMode = 0o750
)
