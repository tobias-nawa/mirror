// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package updater

import (
	"context"
	"fmt"
	"io"
	"os"
	"runtime"
	"time"

	"github.com/tobias-nawa/mirror/internal/installer"
	"github.com/tobias-nawa/mirror/internal/release"
	"github.com/tobias-nawa/mirror/internal/releasefiles"
)

// run is one run of the command: the steps of docs/concepts/15-updates.md, mirror update, in order.
type run struct {
	c    Command
	o    options
	out  io.Writer
	errw io.Writer

	m        installer.Machine
	l        installer.Layout
	settings Settings
	dbDir    string
	state    release.State
	src      releasefiles.Source
	res      release.Result
	man      release.Manifest
	program  release.File
	schema   int
}

func (u *run) main(ctx context.Context) int {
	if u.c.Packager != "" {
		return u.failf("this program was built by %s and does not update itself. Update it with %s.",
			printable(u.c.Packager), printable(u.c.Packager))
	}
	if code := u.find(); code >= 0 {
		return code
	}
	unlock, code := u.lock()
	if code >= 0 {
		return code
	}
	defer unlock()
	return u.locked(ctx)
}

// locked takes the steps after find while this run holds the lock. It reads release-state only now, so a run that
// waited for another one never writes back an older number or drops a revocation.
func (u *run) locked(ctx context.Context) int {
	var err error
	if u.state, err = readState(u.m.Host.Real(u.statePath()), u.c.Sequence); err != nil {
		return u.failf("%v", err)
	}
	if code := u.fetch(ctx); code >= 0 {
		return code
	}
	if code := u.decide(); code >= 0 {
		return code
	}
	u.printPlan()
	if !u.o.apply {
		fmt.Fprintln(u.out, "\nDry run: nothing changed. Run mirror update --apply to make these changes.")
		return exitOK
	}
	if code := u.ask(); code >= 0 {
		return code
	}
	return u.install(ctx)
}

// find takes steps 1 and 2: the installation of mirror install, its service definition, and the rights.
func (u *run) find() int {
	m, err := u.c.machine()
	if err != nil {
		return u.failf("%v", err)
	}
	u.m = m
	l, err := installer.FindInstallation(m.GOOS, m.Paths, m.Exe)
	if err != nil {
		return u.failf("%v. Update it the way it was installed, for example with the package manager or a new "+
			"container image.", err)
	}
	switch {
	case l.Mode == installer.Windows && !m.Privileged:
		return u.failf("run it in a terminal that runs as administrator. Nothing was changed.")
	case l.Mode != installer.LinuxUser && !m.Privileged:
		return u.failf("run it as root, for example with sudo. Nothing was changed.")
	}
	if l, err = installer.WithTools(l, m.Host); err != nil {
		return u.failf("%v", err)
	}
	if err := installer.CheckDefinition(l, m.Host); err != nil {
		return u.failf("%v", err)
	}
	u.l = l
	if u.settings, err = u.c.Settings(m.Host.Real(l.Config)); err != nil {
		return u.failf("the config file %s: %v. Nothing was changed.", l.Config, err)
	}
	if u.dbDir, err = u.dbFolder(); err != nil {
		return u.failf("the config file %s: %v; mirror update writes a file next to it. Nothing was changed.",
			l.Config, err)
	}
	if u.schema, err = u.c.Schema(); err != nil {
		return u.failf("%v", err)
	}
	if info, err := os.Lstat(m.Host.Real(l.Data)); err != nil || !info.IsDir() {
		return u.failf("the data folder %s is not a folder: %v. Nothing was changed.", l.Data, err)
	}
	return -1
}

func (u *run) statePath() string {
	return u.l.ConfigFolderFile(stateName)
}

// fetch takes step 3: the signed files, and every check of the package release.
func (u *run) fetch(ctx context.Context) int {
	var err error
	if u.o.from != "" {
		u.src = releasefiles.Folder{Dir: u.o.from}
	} else if u.src, err = u.c.online(u.o.version); err != nil {
		return u.failf("%v", err)
	}
	in, err := u.src.Signed(ctx)
	if err != nil {
		return u.failf("%v. Nothing was changed.", err)
	}
	u.res, err = u.c.check(in, u.state, release.Request{Version: u.o.version, Now: u.c.now()})
	if err != nil {
		return u.failf("%v; nothing was changed.", err)
	}
	u.man = u.res.Manifest()
	if u.res.RevokeOnly {
		return u.revokeOnly()
	}
	return -1
}

// revokeOnly records a revocation below the highest sequence number. It installs nothing.
func (u *run) revokeOnly() int {
	fmt.Fprintf(u.out, "The release manifest revokes the release key %s. Nothing is installed from it.\n",
		u.res.State.Revoked[len(u.res.State.Revoked)-1])
	if !u.o.apply {
		fmt.Fprintln(u.out, "Dry run: run mirror update --apply to record the revocation.")
		return exitOK
	}
	if err := writeState(u.m.Host.Real(u.statePath()), u.res.State); err != nil {
		return u.failf("%v", err)
	}
	fmt.Fprintln(u.out, "Recorded. Run mirror update again for the newest release.")
	return exitOK
}

// decide checks the version, the cooldown, the schema, and the program for this system.
func (u *run) decide() int {
	pinned := u.o.version != ""
	newer, err := u.res.Newer(u.c.Version)
	switch {
	case err != nil && !pinned:
		return u.failf("the running version %s is not a release; install a release with --version.",
			printable(u.c.Version))
	case !pinned && !newer, pinned && u.man.Version == u.c.Version:
		fmt.Fprintf(u.out, "mirror %s is the newest version; nothing to install.\n", printable(u.c.Version))
		return u.keepState()
	}
	if offered := u.res.Offered(u.settings.Cooldown); u.c.now().Before(offered) {
		if !u.o.skipCooldown {
			fmt.Fprintf(u.errw, "mirror update: %s is in its cooldown until %s (policy.cooldown). Nothing was "+
				"changed; --skip-cooldown installs it now.\n", u.man.Version, offered.UTC().Format(time.RFC3339))
			return exitCooldown
		}
		fmt.Fprintf(u.out, "%s is in its cooldown until %s; --skip-cooldown installs it now.\n", u.man.Version,
			offered.UTC().Format(time.RFC3339))
	}
	if code := u.checkSchema(); code >= 0 {
		return code
	}
	name := release.BinaryName(u.man.Version, u.m.GOOS, runtime.GOARCH)
	f, ok := u.man.File(name)
	if !ok {
		return u.failf("the release %s has no program %s. Nothing was changed.", u.man.Version, name)
	}
	u.program = f
	return -1
}

// keepState writes the state of an accepted manifest that installs nothing, with --apply, so a revocation or a
// higher number counts from now on.
func (u *run) keepState() int {
	if !u.o.apply {
		return exitOK
	}
	if err := writeState(u.m.Host.Real(u.statePath()), u.res.State); err != nil {
		return u.failf("%v", err)
	}
	return exitOK
}

// checkSchema refuses a release that cannot read the database: migrations go only forward (decision 0030).
//
// TODO(#103): restore the backup of --restore with mirror backup restore of the release, once that command
// exists; until then --restore names the backup and stops.
func (u *run) checkSchema() int {
	if err := u.res.CheckSchema(uint64(u.schema), u.o.restore != ""); err != nil {
		return u.failf("%v. Nothing was changed.", err)
	}
	if u.o.restore != "" {
		return u.failf("restoring the backup %s needs mirror backup restore, which this version does not have "+
			"yet. Nothing was changed.", printable(u.o.restore))
	}
	return -1
}

// ask asks the questions of the concept: an unknown newest release, a named version, and the replace. --yes
// answers the last two; only a person on a terminal answers the first, as in the install scripts.
func (u *run) ask() int {
	if u.o.version == "" && u.res.Fresh != nil {
		fmt.Fprintf(u.out, "The newest release is unknown: %v.\n", u.res.Fresh)
		if !u.confirm("Install "+u.man.Version+" without knowing that it is the newest release", false) {
			return exitFail
		}
	}
	if u.o.version != "" &&
		!u.confirm("Install "+u.man.Version+", which may be older than the newest release", true) {
		return exitFail
	}
	if !u.confirm("Replace mirror "+u.c.Version+" with "+u.man.Version+" and restart the service", true) {
		return exitFail
	}
	return -1
}

// printPlan prints the steps of a dry run, and whether the new version migrates the database.
func (u *run) printPlan() {
	fmt.Fprintf(u.out, "mirror update: %s -> %s, from %s\n\n", printable(u.c.Version), u.man.Version, u.src)
	fmt.Fprintf(u.out, "download       %s (%d bytes) -> %s, then check its size and SHA-256\n", u.program.Name,
		u.program.Size, u.l.Incoming())
	plan := installer.UpdatePlan(u.l, u.updatedPath(), nil)
	for _, s := range append(plan.Swap.Steps, plan.Restart.Steps...) {
		fmt.Fprintln(u.out, s.String())
	}
	fmt.Fprintf(u.out, "wait           up to %s until %s answers\n", u.o.wait, u.man.Version)
	if uint64(u.schema) < u.man.Schema {
		fmt.Fprintf(u.out, "\nThe new version migrates the database from schema %d to %d at its start, after a "+
			"backup. Going back after that needs the backup.\n", u.schema, u.man.Schema)
	}
}
