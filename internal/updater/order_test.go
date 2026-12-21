// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package updater

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/release"
	"github.com/tobias-nawa/mirror/internal/releasefiles"
)

// TestFailedSwapLeavesTheService checks that a failure before the swap neither stops the service nor moves a program:
// here mirror.previous is a folder that cannot be removed, and the way back would have moved it into place.
func TestFailedSwapLeavesTheService(t *testing.T) {
	e := newEnv(t)
	e.publish(rel("v0.4.2", 17))
	e.mkdir(e.l.Previous() + "/kept")
	code, _, errw := e.run("--apply", "--yes")
	if code != exitFail || !strings.Contains(errw, "program in place is unchanged") ||
		strings.Contains(errw, "way back") {
		t.Fatalf("exit %d: %s", code, errw)
	}
	if e.read(e.l.Binary) != "old program" || e.read(e.l.Incoming()) != "(missing)" || len(e.h.runs) != 0 {
		t.Errorf("program %q, incoming %q, runs %v", e.read(e.l.Binary), e.read(e.l.Incoming()), e.h.runs)
	}
	if e.read(e.l.DataFile(release.UpdatedFile)) != "(missing)" {
		t.Error("a failed swap left the file updated")
	}
}

// TestFailedSwapNamesAMissingProgram checks the message when the program in place is gone after a failed swap.
func TestFailedSwapNamesAMissingProgram(t *testing.T) {
	e := newEnv(t)
	e.publish(rel("v0.4.2", 17))
	e.mkdir(e.l.Previous() + "/kept")
	e.c.online = removeProgram(e, e.c.online)
	if code, _, errw := e.run("--apply", "--yes"); code != exitFail || !strings.Contains(errw, "is missing") {
		t.Fatalf("exit %d: %s", code, errw)
	}
}

func TestLockRefusesASecondRun(t *testing.T) {
	e := newEnv(t)
	e.publish(rel("v0.4.2", 17))
	e.write(e.l.ConfigFolderFile(lockName), "pid 7, started 2026-12-21T11:00:00Z\n")
	code, _, errw := e.run("--apply", "--yes")
	if code != exitFail || !strings.Contains(errw, e.real(e.l.ConfigFolderFile(lockName))) ||
		!strings.Contains(errw, "(pid 7, started 2026-12-21T11:00:00Z)") {
		t.Fatalf("exit %d: %s", code, errw)
	}
	if e.read(e.l.Binary) != "old program" || e.read(e.l.ConfigFolderFile(lockName)) == "(missing)" ||
		e.read(e.l.Incoming()) != "(missing)" {
		t.Error("a second run changed something or took the lock")
	}
	if err := os.Remove(e.real(e.l.ConfigFolderFile(lockName))); err != nil {
		t.Fatal(err)
	}
	if code, _, errw := e.run("--apply", "--yes"); code != exitOK {
		t.Fatalf("exit %d: %s", code, errw)
	}
	if e.read(e.l.ConfigFolderFile(lockName)) != "(missing)" {
		t.Error("the run kept its lock")
	}
}

func TestLockUnreadable(t *testing.T) {
	e := newEnv(t)
	e.mkdir(e.l.ConfigFolderFile(lockName))
	// Linux and macOS report an existing folder; Windows may refuse the access instead.
	if code, _, errw := e.run(); code != exitFail || !strings.Contains(errw, "lock") {
		t.Fatalf("exit %d: %s", code, errw)
	}
	if got := lockOwner(e.real(e.l.ConfigFolderFile("none"))); !strings.HasPrefix(got, "unreadable") {
		t.Errorf("a missing lock: %s", got)
	}
}

// TestWayBackStopsFirst checks that the way back looks for a backup only after the service stopped: the new
// version writes its backup until then.
func TestWayBackStopsFirst(t *testing.T) {
	e := newEnv(t)
	e.publish(rel("v0.4.2", 17))
	e.h.status = func(int) error { return errNoAnswer }
	backup := "mirror.db.schema-23.20261221T120001.000000000Z.backup"
	e.h.before["--user stop mirror.service"] = func() { e.write(e.l.DataFile(backup), "copy") }
	code, _, errw := e.run("--apply", "--yes", "--wait", "4s")
	if code != exitFail || !strings.Contains(errw, "restore the backup "+backup) {
		t.Fatalf("exit %d: %s", code, errw)
	}
	if slices.Contains(e.h.runs, "systemctl --user start mirror.service") {
		t.Errorf("the old version started on a migrated database: %v", e.h.runs)
	}
}

// TestUpdatedInTheDataFolder checks that the file updated goes only to the data folder of the installation, also
// when the database file lies elsewhere: a folder below the data folder may be a link that the service placed.
func TestUpdatedInTheDataFolder(t *testing.T) {
	e := newEnv(t)
	e.publish(rel("v0.4.2", 17))
	e.mkdir("/srv/db")
	e.c.Settings = func(string) (Settings, error) {
		return Settings{Cooldown: time.Hour, Database: "/srv/db/mirror.db"}, nil
	}
	if code, _, errw := e.run("--apply", "--yes"); code != exitOK {
		t.Fatalf("exit %d: %s", code, errw)
	}
	if _, err := release.ParseUpdated([]byte(e.read(e.l.DataFile(release.UpdatedFile)))); err != nil {
		t.Error(err)
	}
	if e.read("/srv/db/"+release.UpdatedFile) != "(missing)" {
		t.Error("updated next to the database")
	}
}

// TestDataFolderLink checks that a data folder that is a link stops the command before it changes anything.
func TestDataFolderLink(t *testing.T) {
	e := newEnv(t)
	e.publish(rel("v0.4.2", 17))
	data := e.real(e.l.Data)
	if err := os.Rename(data, data+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(data+".real", data); err != nil {
		t.Skipf("cannot create a link: %v", err)
	}
	code, _, errw := e.run("--apply", "--yes")
	if code != exitFail || !strings.Contains(errw, "is not a folder") || e.read(e.l.Binary) != "old program" {
		t.Fatalf("exit %d: %s", code, errw)
	}
}

// TestStateReadUnderTheLock checks that release-state is read only after the lock is taken: a run that finds the
// lock held never reads it, so it cannot write back what it read before another run changed it.
func TestStateReadUnderTheLock(t *testing.T) {
	e := newEnv(t)
	e.publish(rel("v0.4.2", 17))
	e.write(e.l.ConfigFolderFile(stateName), "broken\n")
	e.write(e.l.ConfigFolderFile(lockName), "pid 7, started 2026-12-21T11:00:00Z\n")
	if code, _, errw := e.run("--apply", "--yes"); code != exitFail || !strings.Contains(errw, "the lock") {
		t.Fatalf("exit %d: %s", code, errw)
	}
}

// TestYesDoesNotAnswerFreshness checks that --yes never installs a release whose freshness is unknown: without a
// terminal it refuses and names --version; on a terminal a person answers.
func TestYesDoesNotAnswerFreshness(t *testing.T) {
	e := newEnv(t)
	e.publish(rel("v0.4.2", 17))
	delete(e.files, "/latest/download/release-timestamp")
	code, _, errw := e.run("--apply", "--yes")
	if code != exitFail || !strings.Contains(errw, "--yes does not answer") || !strings.Contains(errw, "--version") ||
		e.read(e.l.Binary) != "old program" {
		t.Fatalf("exit %d: %s", code, errw)
	}
	e.tty, e.answer = true, "n\n"
	if code, _, errw := e.run("--apply", "--yes"); code != exitFail || !strings.Contains(errw, "not confirmed") {
		t.Fatalf("a no on a terminal: exit %d: %s", code, errw)
	}
	e.answer = "y\n"
	if code, _, errw := e.run("--apply", "--yes"); code != exitOK || !strings.Contains(errw, "newest release") {
		t.Fatalf("a yes on a terminal: exit %d: %s", code, errw)
	}
	e.tty = false
	if code, _, errw := e.run("--apply", "--yes", "--version", "v0.4.2"); code != exitOK {
		t.Errorf("--version with --yes: exit %d: %s", code, errw)
	}
}

// removeProgram wraps the online hook so that the program in place is gone before the swap.
func removeProgram(e *env, online func(string) (releasefiles.Source, error)) func(string) (releasefiles.Source,
	error) {
	return func(tag string) (releasefiles.Source, error) {
		if err := os.Remove(e.real(e.l.Binary)); err != nil {
			e.t.Fatal(err)
		}
		return online(tag)
	}
}
