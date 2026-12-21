// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package scrub

import (
	"context"
	"errors"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/store"
)

func TestPassQuarantinesADamagedBlob(t *testing.T) {
	f := newFixture(t)
	good := f.put(t, "good", "good")
	bad := f.put(t, "bad", "left-pad")
	f.damage(t, bad)

	f.runUntil(t, func() bool { return !f.progress(t).LastFinishedAt.IsZero() })

	p := f.progress(t)
	if !p.PassStartedAt.IsZero() || p.LastStartedAt.IsZero() || p.LastFinishedAt.Before(p.LastStartedAt) {
		t.Errorf("progress after a pass: %+v", p)
	}
	got := f.findings()
	if len(got) != 1 || got[0].Digest != bad || !got[0].Quarantined || got[0].Area != blob.AreaBlobs {
		t.Fatalf("recorded findings: %+v", got)
	}
	if in, err := f.blobs.InQuarantine(got[0].Found); err != nil || !in {
		t.Errorf("the damaged blob is not in quarantine: %v, %v", in, err)
	}
	if _, err := f.blobs.Open(context.Background(), good); err != nil {
		t.Errorf("the good blob: %v", err)
	}
	active := f.active(t)
	want := alerts.Subject{Type: "npm", Package: "left-pad", Version: "1.0.0", File: "left-pad.tgz"}
	if damaged := active[kindDamaged]; len(damaged) != 1 || !reflect.DeepEqual(damaged[0].Subject, want) {
		t.Errorf("blob-damaged alerts: %+v", damaged)
	}
	if len(active[kindSlow]) != 0 {
		t.Error("a pass within the interval raised scrub-slow")
	}
	checkDamageEntry(t, f, active[kindDamaged][0], bad, got[0].Found)
}

// checkDamageEntry checks that the alert links the entry blob.damage, and that the entry holds both hashes.
func checkDamageEntry(t *testing.T, f *fixture, v alerts.View, want, found blob.Digest) {
	t.Helper()
	e, err := f.log.Entry(context.Background(), v.EntryNode, v.EntrySeq)
	if err != nil || e.Kind != audit.BlobDamage || e.Package != "left-pad" || e.Code != kindDamaged {
		t.Fatalf("the entry of the alert: %+v, %v", e, err)
	}
	for _, note := range []string{`"expected_sha256","value":"` + want.String(),
		`"found_sha256","value":"` + found.String(), `"found_by","value":"scrub"`} {
		if !strings.Contains(string(e.Details), note) {
			t.Errorf("the entry has no %s: %s", note, e.Details)
		}
	}
}

// TestStopAndResume stops a pass in the middle: the position is stored, and the next start reads only the files
// after it.
func TestStopAndResume(t *testing.T) {
	f := newFixture(t)
	for _, c := range []string{"a", "b", "c", "d"} {
		f.damage(t, f.put(t, c, ""))
	}
	ctx, cancel := context.WithCancel(context.Background())
	f.onRecord = func(blob.Finding) error {
		cancel()
		return nil
	}
	if err := f.job.Run(ctx); err != nil {
		t.Fatal(err)
	}
	first := f.findings()
	p := f.progress(t)
	if len(first) != 1 || p.PassStartedAt.IsZero() || p.Area != "blobs" || p.After != first[0].Digest.String() {
		t.Fatalf("after the stop: findings %+v, progress %+v", first, p)
	}
	f.onRecord = nil
	f.runUntil(t, func() bool { return !f.progress(t).LastFinishedAt.IsZero() })
	all := f.findings()
	if len(all) != 4 {
		t.Fatalf("findings after the resumed pass: %d, want 4", len(all))
	}
	for _, fd := range all[1:] {
		if fd.Digest.String() <= first[0].Digest.String() {
			t.Errorf("the resumed pass read %s again, which is before the position", fd.Digest)
		}
	}
	if got := f.progress(t).LastStartedAt; !got.Equal(p.PassStartedAt) {
		t.Errorf("the resumed pass has the start %v, want the start of the stopped pass %v", got, p.PassStartedAt)
	}
}

func TestRecordErrorStopsThePass(t *testing.T) {
	f := newFixture(t)
	f.damage(t, f.put(t, "x", ""))
	f.onRecord = func(blob.Finding) error { return errors.New("database down") }
	p := store.ScrubProgress{PassStartedAt: time.Now().UTC(), Area: "blobs"}
	if err := f.job.pass(context.Background(), p); err == nil || !strings.Contains(err.Error(), "database down") {
		t.Fatalf("pass: %v", err)
	}
	if got := f.progress(t); got.PassStartedAt.IsZero() {
		t.Errorf("the stopped pass left no position: %+v", got)
	}
}

func TestSlowPass(t *testing.T) {
	f := newFixture(t)
	f.put(t, "a", "")
	f.settings(Settings{Interval: time.Nanosecond, Rate: 1 << 40})
	p := store.ScrubProgress{PassStartedAt: time.Now().Add(-time.Second).UTC(), Area: "blobs"}
	if err := f.job.pass(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	if slow := f.active(t)[kindSlow]; len(slow) != 1 || slow[0].Count != 1 {
		t.Fatalf("scrub-slow after a slow pass: %+v", slow)
	}
	// A slow pass over no file raises at its end.
	empty := newFixture(t)
	empty.settings(Settings{Interval: time.Nanosecond, Rate: 1})
	if err := empty.job.pass(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	if len(empty.active(t)[kindSlow]) != 1 {
		t.Error("a slow pass over no file raised no scrub-slow")
	}
	f.settings(Settings{Interval: time.Hour, Rate: 1 << 40})
	p.PassStartedAt = time.Now().UTC()
	if err := f.job.pass(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	if len(f.active(t)[kindSlow]) != 0 {
		t.Error("a pass within the interval did not clear scrub-slow")
	}
}

func TestNextPassWaitsForTheInterval(t *testing.T) {
	f := newFixture(t)
	last := time.Now().UTC()
	if err := f.st.PutScrubProgress(context.Background(), store.ScrubProgress{LastStartedAt: last,
		LastFinishedAt: last}); err != nil {
		t.Fatal(err)
	}
	f.settings(Settings{Interval: 50 * time.Millisecond, Rate: 1 << 40})
	f.runUntil(t, func() bool { return f.progress(t).LastStartedAt.After(last) })
	if got := f.progress(t).LastStartedAt; got.Sub(last) < 50*time.Millisecond {
		t.Errorf("the next pass started %v after the last one, before the interval", got.Sub(last))
	}

	f.settings(Settings{Interval: time.Hour, Rate: 1 << 40})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if f.job.waitDue(ctx, time.Now()) || f.job.waitDue(ctx, time.Time{}) {
		t.Error("waitDue reported a pass due after the end of ctx")
	}
}

func TestOnePassAtATime(t *testing.T) {
	f := newFixture(t)
	f.job.running.Store(true)
	if err := f.job.Run(context.Background()); !errors.Is(err, ErrRunning) {
		t.Fatalf("a second Run: %v, want ErrRunning", err)
	}
}

func TestRunRetriesAfterAFailure(t *testing.T) {
	f := newFixture(t)
	if err := f.st.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := f.job.Run(ctx); err != nil {
		t.Fatalf("Run on a closed database: %v", err)
	}
	if err := f.job.next(context.Background()); err == nil {
		t.Error("next on a closed database succeeded")
	}
}

func TestPassRefusesBadState(t *testing.T) {
	f := newFixture(t)
	start := time.Now().UTC()
	cases := map[string]struct {
		set Settings
		p   store.ScrubProgress
	}{
		"zero interval":  {Settings{Rate: 1}, store.ScrubProgress{PassStartedAt: start, Area: "blobs"}},
		"zero rate":      {Settings{Interval: time.Hour}, store.ScrubProgress{PassStartedAt: start, Area: "blobs"}},
		"unknown area":   {Settings{Interval: time.Hour, Rate: 1}, store.ScrubProgress{PassStartedAt: start, Area: "tmp"}},
		"bad position":   {Settings{Interval: time.Hour, Rate: 1}, store.ScrubProgress{Area: "blobs", After: "zz"}},
		"quarantine pos": {Settings{Interval: time.Hour, Rate: 1}, store.ScrubProgress{Area: "quarantine", After: "x"}},
	}
	for name, c := range cases {
		f.settings(c.set)
		if err := f.job.pass(context.Background(), c.p); err == nil {
			t.Errorf("%s: the pass ran", name)
		}
	}
}

func TestNew(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Error("New without options succeeded")
	}
	f := newFixture(t)
	j, err := New(Options{Blobs: f.blobs, Store: f.st, Settings: func() Settings { return Settings{} }})
	if err != nil || j.opts.Now == nil || j.opts.Logger == nil {
		t.Errorf("New with the required options: %v", err)
	}
}

func TestPercent(t *testing.T) {
	low, _ := blob.ParseDigest(strings.Repeat("00", 32))
	mid, _ := blob.ParseDigest("80" + strings.Repeat("00", 31))
	high, _ := blob.ParseDigest(strings.Repeat("ff", 32))
	for _, c := range []struct {
		a    blob.Area
		d    blob.Digest
		want int
	}{
		{blob.AreaBlobs, low, 0}, {blob.AreaBlobs, mid, 49}, {blob.AreaBlobs, high, 98}, {blob.AreaQuarantine, low, 99},
	} {
		if got := percent(c.a, c.d); got != c.want {
			t.Errorf("percent(%s, %s) = %d, want %d", c.a, c.d.String()[:4], got, c.want)
		}
	}
}

// TestFindingsWithoutAlertState checks the log lines that stand in for alerts, a stray, and a file that cannot be
// read.
func TestFindingsWithoutAlertState(t *testing.T) {
	f := newFixture(t)
	var logged strings.Builder
	f.job.opts.Alerts = nil
	f.job.opts.Logger = slog.New(slog.NewTextHandler(&logged, nil))
	d := f.put(t, "x", "")
	other := f.put(t, "y", "")
	ctx := context.Background()
	if err := f.st.Close(); err != nil {
		t.Fatal(err)
	}
	for _, fd := range []blob.Finding{
		{Area: blob.AreaBlobs, Stray: "zz"},
		{Area: blob.AreaBlobs, Digest: d, Err: errors.New("read failed")},
		{Area: blob.AreaQuarantine, Digest: d, Found: other, Err: errors.New("move failed")},
	} {
		if err := f.job.finding(ctx, fd); err != nil {
			t.Fatal(err)
		}
	}
	f.job.raise(ctx, alerts.Event{Kind: kindSlow})
	for _, want := range []string{"not a stored file", "cannot read a stored file", "cannot be moved",
		"hash record of a damaged file cannot be read", "alert: blob-damaged", "alert: scrub-slow"} {
		if !strings.Contains(logged.String(), want) {
			t.Errorf("the log has no %q:\n%s", want, logged.String())
		}
	}
}

// TestPositionIsSavedDuringAPass uses a clock that moves past saveEvery at each reading, so every file stores the
// position.
func TestPositionIsSavedDuringAPass(t *testing.T) {
	f := newFixture(t)
	for _, c := range []string{"a", "b", "c"} {
		f.put(t, c, "")
	}
	start := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	var saved []string
	tick := 0
	f.job.opts.Now = func() time.Time {
		tick++
		if p, err := f.st.ScrubProgress(context.Background()); err == nil && p.After != "" {
			saved = append(saved, p.After)
		}
		return start.Add(time.Duration(tick) * (saveEvery + time.Second))
	}
	f.settings(Settings{Interval: 24 * time.Hour, Rate: 1 << 40})
	if err := f.job.pass(context.Background(), store.ScrubProgress{PassStartedAt: start, Area: "blobs"}); err != nil {
		t.Fatal(err)
	}
	if len(saved) < 2 {
		t.Errorf("positions stored during the pass: %q, want one per file", saved)
	}

	// A position that cannot be stored stops the pass; so does a failed write of its end.
	if err := f.st.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.job.pass(context.Background(), store.ScrubProgress{PassStartedAt: start, Area: "blobs"}); err == nil {
		t.Error("a pass whose position cannot be stored succeeded")
	}
	empty := newFixture(t)
	if err := empty.st.Close(); err != nil {
		t.Fatal(err)
	}
	if err := empty.job.pass(context.Background(), store.ScrubProgress{PassStartedAt: start,
		Area: "quarantine"}); err == nil {
		t.Error("a pass whose end cannot be stored succeeded")
	}
}

// TestReloadDuringAPass lowers the rate and the interval in the middle of a pass: the rest of the pass reads at the
// new rate and is judged by the new interval.
func TestReloadDuringAPass(t *testing.T) {
	f := newFixture(t)
	for _, c := range []string{"a", "b", "c"} {
		f.put(t, strings.Repeat(c, 30<<10), "")
	}
	start := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	tick := 0
	f.job.opts.Now = func() time.Time {
		tick++
		return start.Add(time.Duration(tick) * (saveEvery + time.Second))
	}
	f.settings(Settings{Interval: 24 * time.Hour, Rate: 1 << 40})
	// The first file stores the position and reads the settings; from then on 100 KiB per second and an interval
	// that the pass is past.
	f.onRecord = nil
	f.job.opts.Settings = func() Settings {
		if tick == 0 {
			return Settings{Interval: 24 * time.Hour, Rate: 1 << 40}
		}
		return Settings{Interval: time.Second, Rate: 100 << 10}
	}
	began := time.Now()
	if err := f.job.pass(context.Background(), store.ScrubProgress{PassStartedAt: start, Area: "blobs"}); err != nil {
		t.Fatal(err)
	}
	// Two files of 34 KiB each at 100 KiB per second take more than half a second.
	if took := time.Since(began); took < 500*time.Millisecond {
		t.Errorf("the pass took %v after the rate was lowered", took)
	}
	if len(f.active(t)[kindSlow]) != 1 {
		t.Error("the lowered interval raised no scrub-slow")
	}
}

// TestLastPassInTheFuture sets the start of the last pass a year ahead, as after the clock was set back: the next
// pass waits one interval from now, not until that date.
func TestLastPassInTheFuture(t *testing.T) {
	f := newFixture(t)
	var logged strings.Builder
	f.job.opts.Logger = slog.New(slog.NewTextHandler(&logged, nil))
	f.settings(Settings{Interval: 20 * time.Millisecond, Rate: 1 << 40})
	ahead := time.Now().Add(365 * 24 * time.Hour)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if !f.job.waitDue(ctx, ahead) {
		t.Fatal("waitDue waited for the start of the last pass a year ahead")
	}
	if !strings.Contains(logged.String(), "clock was set back") {
		t.Errorf("log = %q", logged.String())
	}
}

// TestDamageWithoutAlertsOrEntry writes the entry without alert state, and raises the alert when the entry cannot be
// written.
func TestDamageWithoutAlertsOrEntry(t *testing.T) {
	f := newFixture(t)
	var logged strings.Builder
	f.job.opts.Logger = slog.New(slog.NewTextHandler(&logged, nil))
	d := f.put(t, "x", "left-pad")
	other := f.put(t, "y", "")
	fd := blob.Finding{Area: blob.AreaBlobs, Digest: d, Found: other, Quarantined: true}
	f.job.opts.Alerts = nil
	f.job.damaged(context.Background(), fd)
	page, err := f.log.Query(context.Background(), audit.Filter{Kind: audit.BlobDamage}, audit.Cursor{}, 10)
	if err != nil || len(page.Entries) != 1 {
		t.Fatalf("entries blob.damage without alert state: %+v, %v", page, err)
	}
	f.job.opts.Alerts = f.al
	f.job.opts.Now = func() time.Time { return time.Time{} }
	f.job.damaged(context.Background(), fd)
	if !strings.Contains(logged.String(), "entry of a damaged file cannot be written") ||
		len(f.active(t)[kindDamaged]) != 1 {
		t.Errorf("a failed entry: log %q, alerts %+v", logged.String(), f.active(t))
	}
}
