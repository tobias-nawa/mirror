// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

// anonymous are the settings of the database that let the mirror npmjs serve without a token.
var anonymous = map[string]string{
	"mirrors.npmjs.pull_without_token":        "true",
	"mirrors.npmjs.pull_without_token_reason": `"build machines in the lab have no token"`,
	"mirrors.npmjs.pull_without_token_owner":  `"bob"`,
}

// saveSettings is a write of Apply that stores settings in the database.
func saveSettings(ctx context.Context, n *node, settings map[string]string) func(_, _ *config.Settings) error {
	return func(_, _ *config.Settings) error {
		return n.st.WriteAgreed(ctx, func(a *store.Agreed) error {
			for k, v := range settings {
				if err := a.SetSetting(ctx, store.Setting{Key: k, Value: v, ChangedBy: "token:1",
					ChangedAt: time.Now()}); err != nil {
					return err
				}
			}
			return nil
		})
	}
}

func stored(settings map[string]string) func(context.Context) (config.Stored, error) {
	return func(context.Context) (config.Stored, error) { return config.Stored{Settings: settings}, nil }
}

// TestApplyKeepsTheSettingsOfTheDatabase: a change through Apply is in force at once, after a reload of the file,
// and after a restart.
func TestApplyKeepsTheSettingsOfTheDatabase(t *testing.T) {
	r, path, _ := reloadMirror(t, "")
	ctx := context.Background()
	demo := r.url("repository", "/npm/npmjs/demo")
	r.want(demo, "", 401, "")
	logged := len(r.stderr.String())
	var old, next *config.Settings
	err := r.n.Apply(ctx, stored(anonymous), func(o, n *config.Settings) error {
		old, next = o, n
		return saveSettings(ctx, r.n, anonymous)(o, n)
	})
	if err != nil {
		t.Fatal(err)
	}
	if old.Mirrors["npmjs"].PullWithoutToken || !next.FromDatabase("mirrors.npmjs.pull_without_token") {
		t.Errorf("Apply passed %v and %v", old.Mirrors["npmjs"], next.Mirrors["npmjs"])
	}
	if alert := "alert=" + alertDefaultOpened + " setting=mirrors.npmjs.pull_without_token"; !strings.Contains(
		r.stderr.String()[logged:], alert) {
		t.Errorf("no %s after the change", alert)
	}
	var held *config.Settings
	if err := r.n.Hold(ctx, func(s *config.Settings) error { held = s; return nil }); err != nil ||
		held != r.n.settings() {
		t.Errorf("Hold: %v", err)
	}
	r.want(demo, "", 200, `"1.0.0"`)
	if code, out, errOut := cli("config", "reload", "--config", path); code != exitOK {
		t.Fatalf("reload = %d, %q, %q", code, out, errOut)
	}
	r.want(demo, "", 200, `"1.0.0"`)
	r.stop()
	r = startServe(t, path, newFakeRegistry(t))
	r.want(r.url("repository", "/npm/npmjs/demo"), "", 200, `"1.0.0"`)
}

func TestApplyChangesNothingOnAFailure(t *testing.T) {
	r, _, _ := reloadMirror(t, "")
	ctx := context.Background()
	demo := r.url("repository", "/npm/npmjs/demo")
	fail := errors.New("write")
	if err := r.n.Apply(ctx, stored(anonymous), func(_, _ *config.Settings) error { return fail }); !errors.Is(err,
		fail) {
		t.Errorf("a failed write: %v", err)
	}
	if err := r.n.Apply(ctx, func(context.Context) (config.Stored, error) { return config.Stored{}, fail },
		nil); !errors.Is(err, fail) {
		t.Errorf("a failed read: %v", err)
	}
	var list config.ErrorList
	if err := r.n.Apply(ctx, stored(map[string]string{"policy.nothing": "1"}), nil); !errors.As(err, &list) {
		t.Errorf("a setting of no key: %v", err)
	}
	r.want(demo, "", 401, "")
	if r.n.settings().FromDatabase("mirrors.npmjs.pull_without_token") {
		t.Error("a failed change is in force")
	}
}

func TestApplyWhileStopping(t *testing.T) {
	n := &node{}
	err := n.Apply(context.Background(), stored(nil), nil)
	if p := service.AsProblem(err); p.Code != service.ProblemUnavailable {
		t.Errorf("%v", err)
	}
	if p := service.AsProblem(n.Hold(context.Background(), nil)); p.Code != service.ProblemUnavailable {
		t.Errorf("Hold while stopping: %v", p)
	}
	n.running = true
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := n.Hold(ctx, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("Hold with an ended context: %v", err)
	}
}

func TestRefusedText(t *testing.T) {
	if got := refusedText(errors.New("the type changed")); got != "the type changed" {
		t.Error(got)
	}
	if got := refusedText(errors.New("cannot read /etc/x")); strings.Contains(got, "/etc") {
		t.Error(got)
	}
}

// TestStartRefusesABrokenSettingOfTheDatabase: a setting of the database that breaks a rule stops the start and
// a reload, with the key.
func TestStartRefusesABrokenSettingOfTheDatabase(t *testing.T) {
	r, path, _ := reloadMirror(t, "")
	ctx := context.Background()
	if err := saveSettings(ctx, r.n, map[string]string{"feed.max_age": `"soon"`})(nil, nil); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := cli("config", "reload", "--config", path); code == exitOK ||
		!strings.Contains(errOut, "max_age") {
		t.Errorf("reload = %d, %q", code, errOut)
	}
	r.stop()
	var stderr bytes.Buffer
	code := serve(ctx, path, &stderr, startOptions{feed: notListed{}, noLocal: true, anyPort: true,
		feedClient: offline{}})
	if code == exitOK || !strings.Contains(stderr.String(), "the settings of the database") ||
		!strings.Contains(stderr.String(), "database.ignore_settings = true") {
		t.Errorf("serve = %d, %s", code, stderr.String())
	}
}

// TestWithStoredNamesTheWayOnce: the hint about ignore_settings comes once, from the check of the setting or from
// the start.
func TestWithStoredNamesTheWayOnce(t *testing.T) {
	r, path, _ := reloadMirror(t, "")
	ctx := context.Background()
	if err := saveSettings(ctx, r.n, map[string]string{"policy.nothing": "1"})(nil, nil); err != nil {
		t.Fatal(err)
	}
	_, err := r.n.withStored(ctx, path, r.n.file, r.n.settings())
	if err == nil || strings.Count(err.Error(), "ignore_settings") != 1 {
		t.Errorf("withStored: %v", err)
	}
}
