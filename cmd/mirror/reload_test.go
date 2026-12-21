// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/fileperm"
	"github.com/tobias-nawa/mirror/internal/hostcall"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

// reloadMirror starts a mirror with the local socket on the config file of testConfig with extra, and returns it
// with the path of the file and a function that writes the file again with other extra keys.
func reloadMirror(t *testing.T, extra string, edits ...func(*startOptions)) (*running, string, func(string)) {
	t.Helper()
	root := t.TempDir()
	host := fmt.Sprintf("\n[host]\nsocket_dir = %q\n", filepath.ToSlash(socketDir(t)))
	path := testConfig(t, root, extra+host)
	r := startServe(t, path, newFakeRegistry(t), append([]func(*startOptions){func(o *startOptions) {
		o.noLocal = false
	}}, edits...)...)
	return r, path, func(next string) { testConfig(t, root, next+host) }
}

// reloadLine is a config.reload entry of the audit log with its changes.
type reloadLine struct {
	auditLine
	Mirror  string
	changes []audit.Change
}

// reloadEntries returns the config.reload entries of the audit log of r that list the changes, oldest first.
func reloadEntries(t *testing.T, r *running) []reloadLine {
	t.Helper()
	var out []reloadLine
	for _, l := range allReloadEntries(t, r) {
		if l.note("keys") != "" {
			out = append(out, l)
		}
	}
	return out
}

// openedEntries returns the config.reload entries of the audit log of r for a setting that a reload opened.
func openedEntries(t *testing.T, r *running) []reloadLine {
	t.Helper()
	var out []reloadLine
	for _, l := range allReloadEntries(t, r) {
		if l.note("keys") == "" {
			out = append(out, l)
		}
	}
	return out
}

func allReloadEntries(t *testing.T, r *running) []reloadLine {
	t.Helper()
	_, export := tokenEntries(t, r)
	var out []reloadLine
	for line := range strings.Lines(export) {
		var l reloadLine
		var d struct {
			Details struct {
				Changes []audit.Change `json:"changes"`
			} `json:"details"`
		}
		if err := json.Unmarshal([]byte(line), &l.auditLine); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(line), &d); err != nil {
			t.Fatal(err)
		}
		if l.Record == "entry" && l.Kind == string(audit.ConfigReload) {
			l.changes, l.Mirror = d.Details.Changes, mirrorOf(t, line)
			out = append(out, l)
		}
	}
	return out
}

func TestConfigReload(t *testing.T) {
	r, path, write := reloadMirror(t, pullWithoutToken)
	demo := r.url("repository", "/npm/npmjs/demo")
	r.want(demo, "", 200, `"1.0.0"`)
	write("")
	code, out, errOut := cli("config", "reload", "--check", "--config", path)
	if code != exitOK || !strings.HasPrefix(out, "can reload ") || !strings.Contains(out, "3 keys would change") ||
		!strings.Contains(out, "mirrors.npmjs.pull_without_token ") {
		t.Fatalf("reload --check = %d, %q, %q", code, out, errOut)
	}
	// The check changes nothing and writes no entry.
	r.want(demo, "", 200, `"1.0.0"`)
	if got := reloadEntries(t, r); len(got) != 0 {
		t.Fatalf("the check wrote %d entries", len(got))
	}
	code, out, errOut = cli("config", "reload", "--config", path)
	if code != exitOK || !strings.Contains(out, ": 3 keys changed\n") || !strings.Contains(out, "true") {
		t.Fatalf("reload = %d, %q, %q", code, out, errOut)
	}
	// The next request runs with the new settings.
	r.want(demo, "", 401, "")
	checkReloadEntry(t, r, path)
	code, out, _ = cli("config", "reload", "--config", path)
	if code != exitOK || !strings.HasSuffix(out, ": no change\n") || len(reloadEntries(t, r)) != 2 {
		t.Errorf("a reload without change = %d, %q", code, out)
	}
}

// checkReloadEntry checks the one config.reload entry of r: the operator, the file, and a change of
// pull_without_token from true to false among 3 keys.
func checkReloadEntry(t *testing.T, r *running, path string) {
	t.Helper()
	got := reloadEntries(t, r)
	if len(got) != 1 {
		t.Fatalf("%d config.reload entries, want 1", len(got))
	}
	checkLocalActor(t, got[0].auditLine)
	if got[0].note("file") != resolvedPath(path) || got[0].note("keys") != "3" ||
		!hasChange(got[0].changes, "mirrors.npmjs.pull_without_token", "true", "false") {
		t.Errorf("entry %+v", got[0])
	}
}

func hasChange(changes []audit.Change, key, old, next string) bool {
	for _, c := range changes {
		if c.Key == key {
			return c.Old == old && c.New == next
		}
	}
	return false
}

func TestConfigReloadRefusesABrokenFile(t *testing.T) {
	t.Setenv("MIRROR_TEST_UNSET_SECRET", "")
	r, path, write := reloadMirror(t, pullWithoutToken)
	demo := r.url("repository", "/npm/npmjs/demo")
	for _, c := range []struct {
		name, extra, want string
	}{
		// The command finds this one before it asks the running mirror.
		{"unknown key", pullWithoutToken + "cooldwon = \"7d\"\n", "mirror.toml:19:1: unknown key."},
		// The running mirror finds these, with the checks that read files.
		{"missing TLS files", pullWithoutToken + "\n[repository]\ntls = \"certificate\"\ntls_cert_file = \"" +
			filepath.ToSlash(filepath.Join(t.TempDir(), "none.crt")) + "\"\ntls_key_file = \"" +
			filepath.ToSlash(filepath.Join(t.TempDir(), "none.key")) + "\"\n", "repository.tls_cert_file"},
		{"metrics", pullWithoutToken + "\n[metrics]\nenabled = true\n", "no metrics port yet"},
		{"secret", pullWithoutToken + "\n[user]\nweb_ui = false\n[admin]\nweb_ui = false\n[oidc]\nissuer = \"https://login.example.com/\"\nclient_id = \"mirror\"\n" +
			"client_secret = \"env:MIRROR_TEST_UNSET_SECRET\"\n[oidc.role_map]\na = \"admin\"\n",
			"oidc.client_secret"},
	} {
		t.Run(c.name, func(t *testing.T) {
			write(c.extra)
			for _, args := range [][]string{{"config", "reload", "--check"}, {"config", "reload"}} {
				code, out, errOut := cli(append(args, "--config", path)...)
				if code != exitFail || out != "" || !strings.Contains(errOut, c.want) {
					t.Errorf("%v = %d, %q, %q; want 1 and %q", args, code, out, errOut, c.want)
				}
			}
			// The running settings stay in force, and nothing is written.
			r.want(demo, "", 200, `"1.0.0"`)
			if got := reloadEntries(t, r); len(got) != 0 {
				t.Errorf("a refused reload wrote %d entries", len(got))
			}
		})
	}
}

func TestConfigReloadRestartKeys(t *testing.T) {
	r, path, _ := reloadMirror(t, "")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	other := t.TempDir()
	// CreateKey makes the file private on every system, which the checks of the start ask of a key file.
	keyCopy := filepath.Join(other, "other.key")
	if err := store.CreateKey(keyCopy); err != nil {
		t.Fatal(err)
	}
	// The key of encrypted blobs lives next to the key file, and the storage folder holds its key id: a copy of the
	// key goes with the copy of the key file.
	blobKey, err := os.ReadFile(filepath.Join(filepath.Dir(r.n.paths.keyFile), blob.KeyFileName))
	if err != nil {
		t.Fatal(err)
	}
	f, err := fileperm.Create(filepath.Join(other, blob.KeyFileName))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(blobKey); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	before := r.n.settings()
	slash := filepath.ToSlash
	for _, c := range []struct{ key, old, next string }{
		{"storage.dir", "/storage\"", "/storage2\""},
		{"database.path", "/db/mirror.db\"", "/db/mirror2.db\""},
		{"database.key_file", slash(filepath.Dir(r.n.paths.keyFile)) + "/database.key\"", slash(keyCopy) + "\""},
		{"tls.ca_dir", "/ca\"", "/ca2\""},
		{"host.socket_dir", "socket_dir = \"", "socket_dir = \"" + slash(other) + "/"},
		{"host.group", "[host]\n", "[host]\ngroup = \"nobody-group\"\n"},
		{"host.service", "[host]\n", "[host]\nservice = \"mirror-other\"\n"},
	} {
		t.Run(c.key, func(t *testing.T) {
			text := strings.Replace(string(original), c.old, c.next, 1)
			if text == string(original) {
				t.Fatalf("%q is not in the file", c.old)
			}
			if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
			wantRestart(t, r, path, c.key)
			if r.n.settings() != before {
				t.Error("a key that needs a restart was applied")
			}
		})
	}
}

// wantRestart checks that a reload of path, and its check, refuse the file and name only key.
func wantRestart(t *testing.T, r *running, path, key string) {
	t.Helper()
	for _, check := range []bool{true, false} {
		res, cerr := r.n.ReloadConfig(context.Background(), testCaller, hostcall.ConfigReloadArgs{
			File: resolvedPath(path), Check: check}, false)
		if cerr == nil || cerr.Code != hostcall.CodeRestartNeeded || len(res.Changes) != 1 ||
			res.Changes[0].Key != key {
			t.Errorf("check %t: %+v, %+v", check, res, cerr)
		}
	}
}

func TestConfigReloadRestartCommand(t *testing.T) {
	r, path, _ := reloadMirror(t, "")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// The command prints the keys and ends with exit code 3.
	text := strings.Replace(string(original), "/storage\"", "/storage2\"", 1)
	if err := os.WriteFile(path, []byte(text+"\n[log]\nlevel = \"debug\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := cli("config", "reload", "--config", path)
	if code != hostcall.ExitRestart || !strings.HasPrefix(out, "restart needed\n  storage.dir") ||
		strings.Contains(out, "log.level") || !strings.Contains(errOut, "restart mirror") {
		t.Errorf("reload = %d, %q, %q", code, out, errOut)
	}
	if r.n.log.Enabled(context.Background(), -4) || len(reloadEntries(t, r)) != 0 {
		t.Error("a reload that needs a restart changed something")
	}
}

// testCaller is an operator of the host as the kernel names one.
var testCaller = hostcall.Caller{Name: "ops", ID: "1000", IDKind: "uid", PID: 4242}

func TestConfigReloadOtherFileAndUsage(t *testing.T) {
	_, path, _ := reloadMirror(t, "")
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "other.toml")
	if err := os.WriteFile(other, text, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := cli("config", "reload", "--config", other)
	if code != exitFail || out != "" || !strings.Contains(errOut, "runs with "+resolvedPath(path)+", not ") ||
		!strings.Contains(errOut, "Nothing changed.") {
		t.Errorf("reload of another file = %d, %q, %q", code, out, errOut)
	}
	t.Setenv(configEnv, "")
	for _, args := range [][]string{{"config", "reload"}, {"config", "reload", "--config", path, "x"},
		{"config", "reload", "--yes"}} {
		if code, _, _ := cli(args...); code != exitUsage {
			t.Errorf("%v = %d", args, code)
		}
	}
	if code, _, errOut := cli("config", "reload", "--config", filepath.Join(t.TempDir(), "none.toml")); code !=
		exitFail || !strings.Contains(errOut, "cannot read the config file") {
		t.Errorf("a missing file = %d, %q", code, errOut)
	}
}

func TestConfigReloadNotRunning(t *testing.T) {
	path := testConfig(t, t.TempDir(), fmt.Sprintf("\n[host]\nsocket_dir = %q\n", filepath.ToSlash(socketDir(t))))
	for _, args := range [][]string{{"config", "reload", "--config", path}, {"config", "reload", "--check",
		"--config", path}} {
		if code, out, errOut := cli(args...); code != hostcall.ExitNotRunning || out != "" ||
			!strings.Contains(errOut, "mirror is not running") {
			t.Errorf("%v = %d, %q, %q", args, code, out, errOut)
		}
	}
}

func TestReloadCallerUnknown(t *testing.T) {
	r, path, _ := reloadMirror(t, "")
	_, cerr := r.n.ReloadConfig(context.Background(), hostcall.Caller{Name: "x"},
		hostcall.ConfigReloadArgs{File: resolvedPath(path)}, false)
	if cerr == nil || cerr.Code != hostcall.CodeCallerUnknown {
		t.Errorf("a caller without an id = %+v", cerr)
	}
	r.stop()
	_, cerr = r.n.ReloadConfig(context.Background(), testCaller, hostcall.ConfigReloadArgs{File: resolvedPath(path)},
		false)
	if cerr == nil || !strings.Contains(cerr.Message, "starting or stopping") {
		t.Errorf("a reload after the stop = %+v", cerr)
	}
}

func TestReloadPrintsWarnings(t *testing.T) {
	_, path, write := reloadMirror(t, "")
	write(expiredExemption)
	code, out, errOut := cli("config", "reload", "--config", path)
	if code != exitOK || !strings.Contains(errOut, "the exemption expired") || !strings.Contains(out, "keys changed") {
		t.Errorf("reload = %d, %q, %q", code, out, errOut)
	}
	var b bytes.Buffer
	printChanges(&b, []hostcall.ConfigChange{{Key: "k\x1b[2J", Old: "a", New: "b"}})
	if strings.Contains(b.String(), "\x1b") {
		t.Errorf("a control character reached the terminal: %q", b.String())
	}
}

// expiredExemption is an exemption of the mirror npmjs that expired: the file loads, and it gets a warning.
const expiredExemption = "\n[[exemptions]]\nmirror = \"npmjs\"\npackage = \"left-pad\"\nversion = \"1.3.0\"\nowner = \"alice\"\n" +
	"reason = \"x\"\nexpires = \"2020-01-01T00:00:00Z\"\n"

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
				typ := ""
				if strings.HasPrefix(k, "mirrors.") {
					typ = "npm"
				}
				if err := a.SetSetting(ctx, store.Setting{Key: k, Value: v, ChangedBy: "token:1", MirrorType: typ,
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
