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
)

func TestDryRunChangesNothing(t *testing.T) {
	e := newEnv(t)
	e.publish(rel("v0.4.2", 17))
	code, out, errw := e.run()
	if code != exitOK || !strings.Contains(out, "v0.4.1 -> v0.4.2") || !strings.Contains(out, "Dry run") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errw)
	}
	if e.read(e.l.Binary) != "old program" || len(e.h.runs) != 0 {
		t.Errorf("a dry run changed the machine: %q %v", e.read(e.l.Binary), e.h.runs)
	}
	if e.read(e.l.ConfigFolderFile(stateName)) != "(missing)" {
		t.Error("a dry run wrote the state")
	}
}

func TestUpdate(t *testing.T) {
	e := newEnv(t)
	e.publish(rel("v0.4.2", 17))
	code, out, errw := e.run("--apply", "--yes")
	if code != exitOK || !strings.Contains(out, "mirror v0.4.2 runs") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errw)
	}
	if e.read(e.l.Binary) != "new program v0.4.2" || e.read(e.l.Previous()) != "old program" {
		t.Errorf("program %q, previous %q", e.read(e.l.Binary), e.read(e.l.Previous()))
	}
	if e.read(e.l.Incoming()) != "(missing)" {
		t.Error("the downloaded file stayed")
	}
	if want := "systemctl --user restart mirror.service"; !slices.Contains(e.h.runs, want) {
		t.Errorf("runs %v, want %q", e.h.runs, want)
	}
	checkUpdated(t, e)
}

// checkUpdated checks the state, the file updated, and the mode of the new program after an update to v0.4.2.
func checkUpdated(t *testing.T, e *env) {
	t.Helper()
	st, err := parseState([]byte(e.read(e.l.ConfigFolderFile(stateName))))
	if err != nil || st.Sequence != 17 {
		t.Errorf("state %+v %v", st, err)
	}
	u, err := release.ParseUpdated([]byte(e.read(e.l.DataFile(release.UpdatedFile))))
	if err != nil || u.From != "v0.4.1" || u.To != "v0.4.2" || u.Pinned || !u.Time.Equal(testStart) {
		t.Errorf("updated %+v %v", u, err)
	}
	if info, err := os.Stat(e.real(e.l.Binary)); err != nil || info.Mode().Perm()&0o111 == 0 {
		t.Errorf("the new program cannot run: %v", err)
	}
}

func TestUpdateFromFolder(t *testing.T) {
	e := newEnv(t)
	dir := t.TempDir()
	for name, b := range e.signer.Folder(rel("v0.4.2", 17), testStart) {
		if err := os.WriteFile(dir+"/"+name, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if code, out, errw := e.run("--from", dir, "--apply", "--yes"); code != exitOK {
		t.Fatalf("exit %d\n%s\n%s", code, out, errw)
	}
	if e.read(e.l.Binary) != "new program v0.4.2" {
		t.Error("not updated from the folder")
	}
}

func TestDryRunNamesMigration(t *testing.T) {
	e := newEnv(t)
	r := rel("v0.4.2", 17)
	r.Schema = 24
	e.publish(r)
	if code, out, _ := e.run(); code != exitOK || !strings.Contains(out, "migrates the database from schema 23 to 24") {
		t.Errorf("exit %d: %s", code, out)
	}
}

func TestNewestAlready(t *testing.T) {
	e := newEnv(t)
	e.publish(rel("v0.4.1", 12))
	if code, _, _ := e.run(); code != exitOK || e.read(e.l.ConfigFolderFile(stateName)) != "(missing)" {
		t.Errorf("a dry run wrote the state: exit %d", code)
	}
	code, out, _ := e.run("--apply")
	if code != exitOK || !strings.Contains(out, "is the newest version") || e.read(e.l.Binary) != "old program" {
		t.Errorf("exit %d: %s", code, out)
	}
	if st, err := parseState([]byte(e.read(e.l.ConfigFolderFile(stateName)))); err != nil || st.Sequence != 12 {
		t.Errorf("the accepted number was not kept: %+v %v", st, err)
	}
}

func TestCooldown(t *testing.T) {
	e := newEnv(t)
	r := rel("v0.4.2", 17)
	r.Published = testStart.Add(-24 * time.Hour)
	e.publish(r)
	code, _, errw := e.run("--apply", "--yes")
	if code != exitCooldown || !strings.Contains(errw, "cooldown until 2026-12-23T12:00:00Z") {
		t.Fatalf("exit %d: %s", code, errw)
	}
	code, out, errw := e.run("--apply", "--yes", "--skip-cooldown")
	if code != exitOK || !strings.Contains(out, "--skip-cooldown installs it now") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errw)
	}
	u, err := release.ParseUpdated([]byte(e.read(e.l.DataFile(release.UpdatedFile))))
	if err != nil || !u.SkipCooldown {
		t.Errorf("updated %+v %v", u, err)
	}
}

func TestPinnedVersion(t *testing.T) {
	e := newEnv(t)
	e.publish(rel("v0.4.2", 17))
	old := rel("v0.3.9", 8)
	e.publish(old)
	e.publish(rel("v0.4.2", 17))
	if code, _, errw := e.run("--version", "v0.3.9", "--apply"); code != exitFail ||
		!strings.Contains(errw, "may be older") {
		t.Fatalf("a named version without --yes and a terminal: exit %d %s", code, errw)
	}
	code, out, errw := e.run("--version", "v0.3.9", "--apply", "--yes")
	if code != exitOK || e.read(e.l.Binary) != "new program v0.3.9" {
		t.Fatalf("exit %d\n%s\n%s", code, out, errw)
	}
	u, err := release.ParseUpdated([]byte(e.read(e.l.DataFile(release.UpdatedFile))))
	if err != nil || !u.Pinned {
		t.Errorf("updated %+v %v", u, err)
	}
	// The state keeps the highest number seen: the built-in 10 here, not the 8 of the older release.
	if st, _ := parseState([]byte(e.read(e.l.ConfigFolderFile(stateName)))); st.Sequence != 10 {
		t.Errorf("state %+v", st)
	}
}

func TestFreshnessUnknownAsks(t *testing.T) {
	e := newEnv(t)
	e.publish(rel("v0.4.2", 17))
	delete(e.files, "/latest/download/release-timestamp")
	code, out, errw := e.run("--apply")
	if code != exitFail || !strings.Contains(out, "newest release is unknown") || e.read(e.l.Binary) != "old program" {
		t.Fatalf("exit %d\n%s\n%s", code, out, errw)
	}
	e.tty, e.answer = true, "n\n"
	if code, _, errw := e.run("--apply"); code != exitFail || !strings.Contains(errw, "not confirmed") {
		t.Errorf("a no: exit %d %s", code, errw)
	}
	e.answer = "y\n"
	if code, _, errw := e.run("--apply"); code != exitOK {
		t.Errorf("three yes: exit %d %s", code, errw)
	}
}

func TestWayBack(t *testing.T) {
	e := newEnv(t)
	e.publish(rel("v0.4.2", 17))
	// The new version never answers; the old one answers after the way back.
	e.h.status = func(int) error {
		if e.read(e.l.Binary) == "old program" {
			return nil
		}
		return errNoAnswer
	}
	code, _, errw := e.run("--apply", "--yes", "--wait", "10s")
	if code != exitFail || !strings.Contains(errw, "v0.4.1 runs again") ||
		!strings.Contains(errw, "journalctl --user -u mirror.service") {
		t.Fatalf("exit %d: %s", code, errw)
	}
	if e.read(e.l.Binary) != "old program" || e.read(e.l.DataFile(release.UpdatedFile)) != "(missing)" {
		t.Errorf("program %q after the way back", e.read(e.l.Binary))
	}
	for _, want := range []string{"systemctl --user stop mirror.service", "systemctl --user start mirror.service"} {
		if !slices.Contains(e.h.runs, want) {
			t.Errorf("runs %v, want %q", e.h.runs, want)
		}
	}
	if e.read(e.l.ConfigFolderFile(stateName)) != "(missing)" {
		t.Error("a failed update wrote the state")
	}
}

func TestWayBackOldDoesNotAnswer(t *testing.T) {
	e := newEnv(t)
	e.publish(rel("v0.4.2", 17))
	e.h.status = func(int) error { return errNoAnswer }
	code, _, errw := e.run("--apply", "--yes", "--wait", "4s")
	if code != exitFail || !strings.Contains(errw, "is back in place, but") {
		t.Fatalf("exit %d: %s", code, errw)
	}
}

func TestWayBackAfterMigration(t *testing.T) {
	e := newEnv(t)
	e.publish(rel("v0.4.2", 17))
	backup := "mirror.db.schema-23.20261221T120001.000000000Z.backup"
	e.h.status = func(int) error {
		e.write(e.l.DataFile(backup), "copy")
		return errNoAnswer
	}
	code, _, errw := e.run("--apply", "--yes", "--wait", "4s")
	if code != exitFail || !strings.Contains(errw, "restore the backup "+backup) {
		t.Fatalf("exit %d: %s", code, errw)
	}
	if slices.Contains(e.h.runs, "systemctl --user start mirror.service") {
		t.Error("the old version started on a migrated database")
	}
	if e.read(e.l.Binary) != "old program" {
		t.Error("the old program is not back")
	}
}

func TestWayBackOnClusterMember(t *testing.T) {
	e := newEnv(t)
	e.member = true
	e.publish(rel("v0.4.2", 17))
	e.h.status = func(int) error { return errNoAnswer }
	code, _, errw := e.run("--apply", "--yes", "--wait", "4s")
	if code != exitFail || !strings.Contains(errw, "member of a cluster") ||
		slices.Contains(e.h.runs, "systemctl --user start mirror.service") {
		t.Fatalf("exit %d: %s %v", code, errw, e.h.runs)
	}
}

func TestWayBackOnFailedRestart(t *testing.T) {
	e := newEnv(t)
	e.publish(rel("v0.4.2", 17))
	e.h.fail["--user restart mirror.service"] = errNoAnswer
	code, _, errw := e.run("--apply", "--yes")
	if code != exitFail || !strings.Contains(errw, "Taking the way back") || e.read(e.l.Binary) != "old program" {
		t.Fatalf("exit %d: %s", code, errw)
	}
}

func TestWayBackStops(t *testing.T) {
	e := newEnv(t)
	e.publish(rel("v0.4.2", 17))
	e.h.fail["--user restart mirror.service"] = errNoAnswer
	e.h.fail["--user stop mirror.service"] = errNoAnswer
	if code, _, errw := e.run("--apply", "--yes"); code != exitFail || !strings.Contains(errw, "by hand") {
		t.Fatalf("exit %d: %s", code, errw)
	}
}

func TestWayBackIgnoresOtherFiles(t *testing.T) {
	e := newEnv(t)
	e.publish(rel("v0.4.2", 17))
	e.write(e.l.DataFile("mirror.db-journal"), "j")
	e.write(e.l.DataFile("mirror.db.schema-23.20261221T110000.000000000Z.backup"), "an older backup")
	e.h.status = func(int) error {
		if e.read(e.l.Binary) == "old program" {
			return nil
		}
		return errNoAnswer
	}
	if code, _, errw := e.run("--apply", "--yes", "--wait", "4s"); code != exitFail ||
		!strings.Contains(errw, "runs again") {
		t.Fatalf("exit %d: %s", code, errw)
	}
}

func TestWayBackDatabaseFolderMissing(t *testing.T) {
	e := newEnv(t)
	e.publish(rel("v0.4.2", 17))
	e.c.Settings = func(string) (Settings, error) {
		return Settings{Cooldown: time.Hour, Database: e.real("/missing/mirror.db")}, nil
	}
	e.h.status = func(int) error { return errNoAnswer }
	code, _, errw := e.run("--apply", "--yes", "--wait", "4s")
	if code != exitFail || !strings.Contains(errw, "cannot look for a backup") {
		t.Fatalf("exit %d: %s", code, errw)
	}
}

func TestDatabaseWithoutFullPath(t *testing.T) {
	e := newEnv(t)
	e.publish(rel("v0.4.2", 17))
	for _, db := range []string{"", "mirror-data/mirror.db"} {
		e.c.Settings = func(string) (Settings, error) { return Settings{Cooldown: time.Hour, Database: db}, nil }
		code, _, errw := e.run("--apply", "--yes")
		if code != exitFail || !strings.Contains(errw, "has no full path") || e.read(e.l.Binary) != "old program" {
			t.Errorf("%q: exit %d: %s", db, code, errw)
		}
	}
}

func TestRevokeOnly(t *testing.T) {
	e := newEnv(t)
	r := rel("v0.4.0", 5)
	r.Revoke = []string{release.KeyID(e.signer.Main.Blob)}
	files := e.publish(r)
	sig := e.signer.Spare.Sign(release.NamespaceRelease, files["release-manifest"])
	e.files["/latest/download/release-manifest.sig"] = sig
	code, out, _ := e.run()
	if code != exitOK || !strings.Contains(out, "record the revocation") {
		t.Fatalf("dry run: exit %d %s", code, out)
	}
	code, out, errw := e.run("--apply")
	if code != exitOK || !strings.Contains(out, "Recorded") || e.read(e.l.Binary) != "old program" {
		t.Fatalf("exit %d\n%s\n%s", code, out, errw)
	}
	st, err := parseState([]byte(e.read(e.l.ConfigFolderFile(stateName))))
	if err != nil || st.Sequence != 5 || len(st.Revoked) != 1 {
		t.Errorf("state %+v %v", st, err)
	}
}

// TestWaitEndsAtTheDeadline checks that no call of mirror status starts at or after --wait and that the last pause
// is cut to the deadline.
func TestWaitEndsAtTheDeadline(t *testing.T) {
	e := newEnv(t)
	e.publish(rel("v0.4.2", 17))
	start := e.clock
	var at []time.Duration
	e.h.status = func(int) error {
		if e.read(e.l.Binary) == "old program" {
			return nil
		}
		at = append(at, e.clock.Sub(start))
		return errNoAnswer
	}
	code, _, errw := e.run("--apply", "--yes", "--wait", "5s")
	if code != exitFail || !strings.Contains(errw, "did not answer within 5s") {
		t.Fatalf("exit %d: %s", code, errw)
	}
	want := []time.Duration{0, 2 * time.Second, 4 * time.Second}
	if !slices.Equal(at, want) {
		t.Errorf("status calls at %v, want %v", at, want)
	}
	if got := e.clock.Sub(start); got != 5*time.Second {
		t.Errorf("waited %s for the new version, want 5s", got)
	}
}
