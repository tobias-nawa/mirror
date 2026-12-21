// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package updater

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"regexp"
	"time"

	"github.com/tobias-nawa/mirror/internal/installer"
	"github.com/tobias-nawa/mirror/internal/release"
)

// pollEvery is the pause between two questions to the new version while it starts.
const pollEvery = 2 * time.Second

// install takes steps 4 to 7: download and check the program, swap, restart, wait, and record the state. A failure
// before the swap is done leaves the service alone; after it, the command takes the way back.
func (u *run) install(ctx context.Context) int {
	updated, err := u.updatedFile()
	if err != nil {
		return u.failf("%v. Nothing was changed.", err)
	}
	if err := u.download(ctx); err != nil {
		return u.failf("%v. Nothing was changed.", err)
	}
	start := u.c.now()
	h := u.m.Host
	fmt.Fprintln(u.out)
	plan := installer.UpdatePlan(u.l, u.updatedPath(), updated)
	if err := plan.Swap.Apply(h, u.out); err != nil {
		return u.swapFailed(err)
	}
	if err := plan.Restart.Apply(h, u.out); err != nil {
		return u.wayBack(start, err)
	}
	if err := u.waitReady(); err != nil {
		return u.wayBack(start, err)
	}
	st := u.res.State
	st.Sequence = max(st.Sequence, u.state.Sequence)
	if err := writeState(h.Real(u.statePath()), st); err != nil {
		return u.failf("mirror %s runs, but %v", u.man.Version, err)
	}
	fmt.Fprintf(u.out, "mirror %s runs. The update took %s.\n", u.man.Version,
		u.c.now().Sub(start).Round(time.Second))
	return exitOK
}

// download writes the program of the release to Incoming, a new file of the command with mode 0700, and checks its
// size and SHA-256 on disk. On Windows it inherits the list of the program folder, which only SYSTEM,
// Administrators, and TrustedInstaller may change. A file left by an earlier run is removed first.
func (u *run) download(ctx context.Context) (err error) {
	path := u.m.Host.Real(u.l.Incoming())
	if err := removeMissing(path); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, removeMissing(path))
		}
	}()
	body, err := u.src.Open(ctx, u.program.Name, u.program.Size)
	if err != nil {
		return err
	}
	defer body.Close()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, body)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return fmt.Errorf("download %s: %w", u.program.Name, err)
	}
	check, err := os.Open(path)
	if err != nil {
		return err
	}
	err = u.res.CheckFile(u.program.Name, check)
	if err = errors.Join(err, check.Close()); err != nil {
		return err
	}
	// The service account runs the program: it reads and runs it, and only its owner may change it.
	return os.Chmod(path, 0o755)
}

// updatedFile is the content of the file updated: the versions, the flags, the time, and the caller.
func (u *run) updatedFile() ([]byte, error) {
	account := "unknown"
	if cur, err := user.Current(); err == nil {
		account = cur.Username
	}
	return release.Updated{From: u.c.Version, To: u.man.Version, Pinned: u.o.version != "",
		SkipCooldown: u.o.skipCooldown, Time: u.c.now().UTC(), Account: account}.Marshal()
}

// waitReady asks the service through the program in place until it answers with its version and serves, every
// pollEvery up to --wait. No call starts at or after the deadline, so the wait ends at --wait plus the one call
// under way, which the host call bounds by its answer time. After the way back the program in place is the old one,
// and it waits for the old version. `mirror status` of the new program fails while the old version or no version
// answers.
func (u *run) waitReady() error {
	end := u.c.now().Add(u.o.wait)
	argv := u.l.StatusArgv()
	argv[0] = u.m.Host.Real(argv[0])
	for {
		last := u.m.Host.Run(argv)
		if last == nil {
			return nil
		}
		left := end.Sub(u.c.now())
		if left > 0 {
			u.c.sleep(min(pollEvery, left))
			left = end.Sub(u.c.now())
		}
		if left <= 0 {
			return fmt.Errorf("the new version did not answer within %s: %w", u.o.wait, last)
		}
	}
}

// swapFailed reports a failed swap. The old program is still in place and the service was not touched, so only
// the checked file at Incoming goes.
func (u *run) swapFailed(cause error) int {
	h := u.m.Host
	if _, err := os.Lstat(h.Real(u.l.Binary)); err != nil {
		return u.failf("%v. The service was not restarted, but %s is missing: move %s back to %s by hand.", cause,
			u.l.Binary, u.l.Previous(), u.l.Binary)
	}
	if err := removeMissing(h.Real(u.l.Incoming())); err != nil {
		return u.failf("%v. The service was not restarted; remove %s by hand: %v.", cause, u.l.Incoming(), err)
	}
	return u.failf("%v. The service was not restarted, and the program in place is unchanged.", cause)
}

// wayBack stops the service, then looks for a backup of the database, and moves the old program back. It starts
// the old version again only when the database still has a schema that it reads: a backup that the new version
// wrote after start means it migrated, and only a stopped service has finished writing it. On a member of a
// cluster it leaves the node stopped (docs/concepts/10-cluster-mode.md).
func (u *run) wayBack(start time.Time, cause error) int {
	fmt.Fprintf(u.errw, "mirror update: %v\nTaking the way back to %s.\n", cause, printable(u.c.Version))
	if err := installer.StopPlan(u.l).Apply(u.m.Host, u.out); err != nil {
		return u.failf("the way back stopped: %v. Stop the service, move %s to %s by hand, then start it.", err,
			u.l.Previous(), u.l.Binary)
	}
	backup, err := u.migrationBackup(start)
	if err != nil {
		fmt.Fprintf(u.errw, "mirror update: cannot look for a backup of the database: %v\n", err)
	}
	restart := backup == "" && err == nil && !u.c.member()
	if err := installer.BackPlan(u.l, u.updatedPath(), restart).Apply(u.m.Host, u.out); err != nil {
		return u.failf("the way back stopped: %v. Move %s to %s by hand, then start the service.",
			err, u.l.Previous(), u.l.Binary)
	}
	switch {
	case u.c.member():
		return u.failf("this node is a member of a cluster: it stays stopped with %s in place. Take the way "+
			"back of the cluster (docs/concepts/10-cluster-mode.md, Upgrades).", printable(u.c.Version))
	case backup != "":
		return u.failf("%s migrated the database first. The service stays stopped: restore the backup %s with "+
			"mirror backup restore, then start the service. Changes after that backup are lost.",
			u.man.Version, backup)
	case err != nil:
		return u.failf("the service stays stopped until the database is checked.")
	}
	if werr := u.waitReady(); werr != nil {
		return u.failf("%s is back in place, but %v", printable(u.c.Version), werr)
	}
	return u.failf("%s runs again. See the log of the failed start of %s: %s", printable(u.c.Version),
		u.man.Version, logHint(u.l))
}

// backupName is the name of a backup before a migration: <database file>.schema-<n>.<time>.backup (decision 0030,
// store.backupPath).
var backupName = regexp.MustCompile(`^\.schema-[0-9]+\.([0-9]{8}T[0-9]{6}\.[0-9]{9}Z)\.backup$`)

// migrationBackup returns the name of a backup of the database written at or after start: the new version
// migrated the database, which the old one cannot read.
func (u *run) migrationBackup(start time.Time) (string, error) {
	entries, err := os.ReadDir(u.m.Host.Real(u.dbDir))
	if err != nil {
		return "", err
	}
	base := path.Base(filepath.ToSlash(u.settings.Database))
	for _, e := range entries {
		name := e.Name()
		if len(name) <= len(base) || name[:len(base)] != base {
			continue
		}
		m := backupName.FindStringSubmatch(name[len(base):])
		if m == nil {
			continue
		}
		t, err := time.Parse("20060102T150405.000000000Z", m[1])
		if err == nil && !t.Before(start.UTC().Truncate(time.Second)) {
			return name, nil
		}
	}
	return "", nil
}

// logHint names the log of the service on each system.
func logHint(l installer.Layout) string {
	switch l.Mode {
	case installer.LinuxSystem:
		return "journalctl -u mirror.service"
	case installer.LinuxUser:
		return "journalctl --user -u mirror.service"
	case installer.Darwin:
		return l.LogDir + "/mirror.log"
	}
	return "the event log Application, source mirror"
}
