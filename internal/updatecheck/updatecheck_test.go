// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package updatecheck

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/release"
	"github.com/tobias-nawa/mirror/internal/release/releasetest"
	"github.com/tobias-nawa/mirror/internal/store"
)

func TestAvailableAndCooldown(t *testing.T) {
	e := newEnv(t)
	e.publish("v0.4.2", 17, now.Add(-24*time.Hour))
	u := e.once(e.checker("v0.4.1", 12))
	if u.Outcome != Cooldown || u.Version != "v0.4.2" || u.Sequence != 17 || u.Freshness != "" ||
		!u.Offered.Equal(now.Add(48*time.Hour)) || !u.GoodAt.Equal(now) {
		t.Errorf("in its cooldown: %+v", u)
	}
	e.wantActive()
	e.publish("v0.4.2", 17, now.Add(-4*24*time.Hour))
	if u = e.once(e.checker("v0.4.1", 12)); u.Outcome != Available {
		t.Errorf("after its cooldown: %+v", u)
	}
	e.wantActive("update-available v0.4.2")
	if !strings.Contains(e.logs.String(), "version=v0.4.2") {
		t.Errorf("log: %s", e.logs)
	}
	// A newer release ends the alert of the older one.
	e.publish("v0.4.3", 18, now.Add(-4*24*time.Hour))
	e.once(e.checker("v0.4.1", 12))
	e.wantActive("update-available v0.4.3")
	// The node runs that version now: the alert ends.
	if u = e.once(e.checker("v0.4.3", 18)); u.Outcome != Newest {
		t.Errorf("running the newest: %+v", u)
	}
	e.wantActive()
}

func TestFetchFailedKeepsTheLastGoodResult(t *testing.T) {
	e := newEnv(t)
	e.publish("v0.4.2", 17, now.Add(-4*24*time.Hour))
	e.once(e.checker("v0.4.1", 12))
	e.setStatus(http.StatusBadGateway)
	u := e.once(e.checker("v0.4.1", 12))
	if u.Outcome != Failed || !strings.Contains(u.Reason, "502") || u.Version != "v0.4.2" || u.Sequence != 17 {
		t.Errorf("failed: %+v", u)
	}
	e.wantActive("update-available v0.4.2", "update-check-failed")
	if strings.Contains(e.logs.String(), "502") {
		t.Errorf("the log has text of the release page: %s", e.logs)
	}
	e.setStatus(http.StatusOK)
	e.once(e.checker("v0.4.1", 12))
	e.wantActive("update-available v0.4.2")
}

func TestRefused(t *testing.T) {
	e := newEnv(t)
	e.publish("v0.4.2", 17, now.Add(-4*24*time.Hour))
	e.once(e.checker("v0.4.1", 12))
	for name, change := range map[string]func(releasetest.Files){
		"other key": func(f releasetest.Files) {
			f["release-manifest.sig"] = releasetest.NewKey().Sign(release.NamespaceRelease, f["release-manifest"])
		},
		"lower sequence": func(f releasetest.Files) {
			m := releasetest.Manifest(releasetest.Release{Version: "v0.4.2", Sequence: 16, Published: now,
				Files: map[string][]byte{"x": []byte("x")}})
			f["release-manifest"], f["release-manifest.sig"] = m, e.signer.Main.Sign(release.NamespaceRelease, m)
		},
	} {
		e.publish("v0.4.2", 17, now.Add(-4*24*time.Hour))
		change(e.files)
		u := e.once(e.checker("v0.4.1", 12))
		if u.Outcome != Refused || u.Reason == "" || u.Version != "v0.4.2" || u.Sequence != 17 {
			t.Errorf("%s: %+v", name, u)
		}
		e.wantActive("release-refused", "update-available v0.4.2")
	}
	e.publish("v0.4.2", 17, now.Add(-4*24*time.Hour))
	e.once(e.checker("v0.4.1", 12))
	e.wantActive("update-available v0.4.2")
}

// TestCandidateNeverReported checks that a release candidate as the newest release is refused, never offered.
func TestCandidateNeverReported(t *testing.T) {
	e := newEnv(t)
	e.publish("v0.5.0-rc.1", 20, now.Add(-4*24*time.Hour))
	if u := e.once(e.checker("v0.4.1", 12)); u.Outcome != Refused || u.Version != "" {
		t.Errorf("candidate: %+v", u)
	}
	e.wantActive("release-refused")
}

func TestFreshnessUnknown(t *testing.T) {
	e := newEnv(t)
	e.publish("v0.4.2", 17, now.Add(-4*24*time.Hour))
	delete(e.files, "release-timestamp")
	u := e.once(e.checker("v0.4.1", 12))
	if u.Outcome != Available || !strings.Contains(u.Freshness, "no release timestamp") {
		t.Errorf("no timestamp: %+v", u)
	}
	e.wantActive("release-freshness-unknown", "update-available v0.4.2")
	e.publish("v0.4.2", 17, now.Add(-4*24*time.Hour))
	e.files["release-timestamp"] = releasetest.Timestamp(17, e.files["release-manifest"], now.Add(-8*24*time.Hour),
		7*24*time.Hour)
	e.files["release-timestamp.sig"] = e.signer.Stamp.Sign(release.NamespaceTimestamp, e.files["release-timestamp"])
	if u = e.once(e.checker("v0.4.1", 12)); !strings.Contains(u.Freshness, "expired") {
		t.Errorf("expired: %+v", u)
	}
	e.publish("v0.4.2", 17, now.Add(-4*24*time.Hour))
	e.once(e.checker("v0.4.1", 12))
	e.wantActive("update-available v0.4.2")
}

// TestRevocation checks that a manifest of the spare key that revokes the main key below the highest number resets
// the stored number and offers nothing.
func TestRevocation(t *testing.T) {
	e := newEnv(t)
	e.publish("v0.4.2", 900, now.Add(-4*24*time.Hour))
	e.once(e.checker("v0.4.1", 12))
	m := releasetest.Manifest(releasetest.Release{Version: "v0.4.3", Sequence: 20, Published: now,
		Revoke: []string{release.KeyID(e.signer.Main.Blob)}, Files: map[string][]byte{"x": []byte("x")}})
	e.set(releasetest.Files{"release-manifest": m, "release-manifest.sig": e.signer.Spare.Sign(release.NamespaceRelease,
		m)})
	u := e.once(e.checker("v0.4.1", 12))
	if u.Outcome != Newest || u.Sequence != 20 || len(u.Revoked) != 1 || u.Version != "v0.4.2" {
		t.Errorf("revocation: %+v", u)
	}
	// The main key is refused from now on.
	e.publish("v0.4.4", 21, now.Add(-4*24*time.Hour))
	if u = e.once(e.checker("v0.4.1", 12)); u.Outcome != Refused || !strings.Contains(u.Reason, "revoked") {
		t.Errorf("after the revocation: %+v", u)
	}
}

func TestDevBuildIsOfferedNothing(t *testing.T) {
	e := newEnv(t)
	e.publish("v0.4.2", 17, now.Add(-4*24*time.Hour))
	if u := e.once(e.checker("dev", 0)); u.Outcome != Newest || !strings.Contains(u.Reason, "no release version") {
		t.Errorf("dev: %+v", u)
	}
	e.wantActive()
}

// TestFloorFromTheBinary checks that the sequence number built into the binary is the floor of a new database.
func TestFloorFromTheBinary(t *testing.T) {
	e := newEnv(t)
	e.publish("v0.4.2", 17, now.Add(-4*24*time.Hour))
	if u := e.once(e.checker("v0.4.2", 30)); u.Outcome != Refused || u.Sequence != 30 {
		t.Errorf("below the floor: %+v", u)
	}
}

func TestNewRefuses(t *testing.T) {
	e := newEnv(t)
	good := e.checker("v0.4.1", 0).o
	for name, change := range map[string]func(*Options){
		"no store":    func(o *Options) { o.Store = nil },
		"no cooldown": func(o *Options) { o.Cooldown = nil },
		"minute":      func(o *Options) { o.Minute = minutesPerDay },
		"negative":    func(o *Options) { o.Minute = -1 },
	} {
		o := good
		change(&o)
		if _, err := New(o); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	c, err := New(Options{Store: e.st, Alerts: e.alerts, Source: good.Source, Cooldown: good.Cooldown})
	if err != nil || !c.Enabled() {
		t.Fatalf("defaults: %v", err)
	}
	if _, err := c.Last(context.Background()); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("Last before the first check: %v", err)
	}
	// Without keys built in, release.Check refuses every manifest.
	e.publish("v0.4.2", 17, now)
	if u, err := c.Once(context.Background()); err != nil || u.Outcome != Refused ||
		!strings.Contains(u.Reason, "no key") {
		t.Errorf("built-in keys: %+v %v", u, err)
	}
}

func TestReasonIsCut(t *testing.T) {
	r := reason(errors.New(strings.Repeat("a", 2000) + "\xff"))
	if len(r) > maxReason || !strings.HasSuffix(r, "...") {
		t.Errorf("reason has %d bytes", len(r))
	}
}
