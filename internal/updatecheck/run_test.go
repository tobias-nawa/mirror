// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package updatecheck

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/release"
)

func TestNextAndPickMinute(t *testing.T) {
	for _, c := range []struct {
		now    time.Time
		minute int
		want   time.Time
	}{
		{now, 600, time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)},
		{now, 721, time.Date(2026, 12, 21, 12, 1, 0, 0, time.UTC)},
		{now, 720, time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)},
		{time.Date(2026, 12, 31, 23, 59, 30, 0, time.FixedZone("x", 3600)), 0,
			time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)},
	} {
		if got := Next(c.now, c.minute); !got.Equal(c.want) {
			t.Errorf("Next(%v, %d) = %v, want %v", c.now, c.minute, got, c.want)
		}
	}
	for range 1000 {
		if m := PickMinute(); m < 0 || m >= minutesPerDay {
			t.Fatalf("minute %d", m)
		}
	}
}

// TestRun checks that Run waits for the minute of the day, checks, and skips the check while update.check is off.
func TestRun(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		e := newEnv(t)
		e.publish("v0.4.2", 17, now.Add(-4*24*time.Hour))
		c := e.checker("v0.4.1", 12)
		c.o.Enabled = func() bool { return enabled }
		ctx, cancel := context.WithCancel(context.Background())
		var waits []time.Duration
		c.o.After = func(d time.Duration) <-chan time.Time {
			waits = append(waits, d)
			if len(waits) > 1 {
				cancel()
				return nil
			}
			ch := make(chan time.Time, 1)
			ch <- now
			return ch
		}
		c.Run(ctx)
		if len(waits) != 2 || waits[0] != 22*time.Hour {
			t.Errorf("enabled %v: waits %v", enabled, waits)
		}
		if requests := e.count(); (requests > 0) != enabled {
			t.Errorf("enabled %v: %d requests", enabled, requests)
		}
		if !c.NextCheck().Equal(now.Add(22 * time.Hour)) {
			t.Errorf("next %v", c.NextCheck())
		}
	}
}

func writeUpdated(t *testing.T, dir string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, release.UpdatedFile)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRecordInstall(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	dir := t.TempDir()
	if entry, err := RecordInstall(ctx, dir, e.st, e.log, now); entry != nil || err != nil {
		t.Fatalf("without the file: %v %v", entry, err)
	}
	data, err := release.Updated{From: "v0.4.1", To: "v0.4.2", Pinned: true, Restore: "mirror.db.schema-3.x.backup",
		Time: now.Add(-time.Minute), Account: "root"}.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	path := writeUpdated(t, dir, data)
	entry, err := RecordInstall(ctx, dir, e.st, e.log, now)
	if err != nil || entry == nil {
		t.Fatalf("record: %v %v", entry, err)
	}
	if entry.Kind != audit.UpdateInstall || entry.Actor != "local:root" || entry.Version != "v0.4.2" {
		t.Errorf("entry %+v", entry)
	}
	for _, want := range []string{`"pinned","value":"true"`, `"from","value":"v0.4.1"`, `"restore"`} {
		if !strings.Contains(string(entry.Details), want) {
			t.Errorf("details %s, want %s", entry.Details, want)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("the file stays: %v", err)
	}
}

func TestRecordInstallRefuses(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	for name, data := range map[string][]byte{
		"not JSON":      []byte("v0.4.2\n"),
		"no account":    []byte(`{"from":"v0.4.1","to":"v0.4.2","pinned":false,"skip_cooldown":false,"time":"2026-12-21T11:00:00Z","account":""}`),
		"unknown field": []byte(`{"from":"v0.4.1","to":"v0.4.2","x":1}`),
		"too large":     []byte(strings.Repeat(" ", 5000)),
	} {
		dir := t.TempDir()
		path := writeUpdated(t, dir, data)
		if _, err := RecordInstall(ctx, dir, e.st, e.log, now); err == nil || !strings.Contains(err.Error(), path) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := os.Stat(path); err != nil {
			t.Errorf("%s: the file is gone: %v", name, err)
		}
	}
	// A folder in place of the file cannot be read.
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, release.UpdatedFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := RecordInstall(ctx, dir, e.st, e.log, now); err == nil {
		t.Error("a folder named updated passed")
	}
}

// TestClosedDatabase checks the paths where the database cannot be read or written: Once and RecordInstall return
// the error, and Run logs it and goes on.
func TestClosedDatabase(t *testing.T) {
	e := newEnv(t)
	e.publish("v0.4.2", 17, now.Add(-4*24*time.Hour))
	c := e.checker("v0.4.1", 12)
	data, err := release.Updated{From: "v0.4.1", To: "v0.4.2", Time: now, Account: "root"}.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := writeUpdated(t, dir, data)
	if err := e.st.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Once(context.Background()); err == nil {
		t.Error("Once on a closed database")
	}
	if _, err := RecordInstall(context.Background(), dir, e.st, e.log, now); err == nil ||
		!strings.Contains(err.Error(), "update.install") {
		t.Errorf("RecordInstall on a closed database: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("the file is gone without its entry: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	c.o.After = func(time.Duration) <-chan time.Time {
		if calls++; calls > 1 {
			cancel()
			return nil
		}
		ch := make(chan time.Time, 1)
		ch <- now
		return ch
	}
	c.Run(ctx)
	if !strings.Contains(e.logs.String(), "the result was not stored") {
		t.Errorf("log: %s", e.logs)
	}
}
