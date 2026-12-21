// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package installer

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// stepsOf returns the steps that change something, a Run as its argument list.
func stepsOf(p Plan) []string {
	var out []string
	for _, s := range p.Steps {
		if s.Keep != "" {
			continue
		}
		switch s.Kind {
		case Run:
			out = append(out, "run "+strings.Join(s.Argv, " "))
		default:
			out = append(out, s.String())
		}
	}
	return out
}

func hasChange(p Plan, sub string) bool {
	return slices.ContainsFunc(stepsOf(p), func(c string) bool { return strings.Contains(c, sub) })
}

func TestInstallFreshMachine(t *testing.T) {
	for _, tc := range []struct {
		mode      Mode
		want      []string
		questions int
	}{
		{LinuxSystem, []string{"run /usr/sbin/groupadd --system mirror-operators",
			"--shell /usr/sbin/nologin --groups mirror-operators --comment mirror service mirror",
			"create key     /etc/mirror/database.key, mode 0600, owner mirror:mirror",
			"write file     /etc/mirror/mirror.toml, mode 0640, owner root:mirror-operators",
			"create folder  /var/lib/mirror, mode 0700, owner mirror:mirror",
			"write file     /etc/systemd/system/mirror.service, mode 0644, owner root:root",
			"run /usr/bin/systemctl enable --now mirror.service"}, 1},
		{LinuxUser, []string{"copy program   /build/mirror -> /srv/alice/.local/bin/mirror, mode 0755, owner you",
			"create key     /srv/alice/.config/mirror/database.key, mode 0600, owner you",
			"write file     /srv/alice/.config/mirror/mirror.toml, mode 0600, owner you",
			"create folder  /srv/alice/.config/systemd/user, mode 0755",
			"run /usr/bin/systemctl --user enable --now mirror.service"}, 0},
		{Darwin, []string{"run /usr/bin/dscl . -create /Users/_mirror UniqueID 400",
			"run /usr/bin/dscl . -create /Groups/mirror-operators PrimaryGroupID 399",
			"run /usr/sbin/dseditgroup -o edit -a _mirror -t user mirror-operators",
			"create folder  /Library/Application Support/mirror/run, mode 0750, owner _mirror:mirror-operators",
			"write file     /Library/LaunchDaemons/mirror.plist, mode 0644, owner root:wheel",
			"run /bin/launchctl bootstrap system /Library/LaunchDaemons/mirror.plist"}, 2},
		{Windows, []string{`run C:\Windows\system32\net.exe localgroup mirror-operators /add`,
			`create service mirror, account NT SERVICE\mirror, start automatic: "C:\Program Files\mirror\mirror.exe"` +
				` serve --config C:\ProgramData\mirror\mirror.toml`,
			`create folder  C:\ProgramData\mirror, owner Administrators, full control SYSTEM, Administrators ` +
				`(also below), read NT SERVICE\mirror, mirror-operators, nothing inherited`,
			`create folder  C:\ProgramData\mirror\data, owner Administrators, full control SYSTEM, ` +
				`Administrators, NT SERVICE\mirror (also below), nothing inherited`,
			`create key     C:\ProgramData\mirror\database.key, owner Administrators`,
			`write file     C:\ProgramData\mirror\mirror.toml, owner Administrators, full control SYSTEM, ` +
				`Administrators, read NT SERVICE\mirror, mirror-operators, nothing inherited`,
			"start service  mirror"}, 1},
	} {
		t.Run(tc.mode.String(), func(t *testing.T) {
			p, err := Install(mustLayout(tc.mode), newFake(), testOptions)
			if err != nil {
				t.Fatal(err)
			}
			for _, w := range tc.want {
				if !hasChange(p, w) {
					t.Errorf("no step %q in\n%s", w, strings.Join(stepsOf(p), "\n"))
				}
			}
			if len(p.Questions) != tc.questions {
				t.Errorf("questions %q, want %d", p.Questions, tc.questions)
			}
			h := newFake()
			if err := p.Apply(h, &strings.Builder{}); err != nil {
				t.Fatal(err)
			}
			if len(h.calls) != len(stepsOf(p)) {
				t.Errorf("Apply made %d changes, the plan has %d", len(h.calls), len(stepsOf(p)))
			}
		})
	}
}

// installed is a fake machine on which the plan of the mode is applied already.
func installed(t *testing.T, m Mode) *fakeHost {
	t.Helper()
	h := newFake()
	p, err := Install(mustLayout(m), h, testOptions)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Apply(h, &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{linuxUser, darwinUser, operators} {
		h.users[n], h.groups[n] = true, true
		h.members[n+" "+operators] = true
	}
	l := mustLayout(Windows)
	h.services[serviceName] = &ServiceConfig{Command: windowsCommandLine([]string{l.Binary, "serve", "--config",
		l.Config}), Account: windowsUser, UnrestrictedSID: true}
	h.same = true
	h.calls = nil
	return h
}

func TestInstallAgainKeepsEverything(t *testing.T) {
	for _, m := range []Mode{LinuxSystem, LinuxUser, Darwin, Windows} {
		t.Run(m.String(), func(t *testing.T) {
			p, err := Install(mustLayout(m), installed(t, m), testOptions)
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range p.Steps {
				if s.Keep == "" && s.Kind != Run && s.Kind != StartService {
					t.Errorf("step %q changes something on a second run", s)
				}
			}
			if len(p.Questions) != 0 {
				t.Errorf("questions on a second run: %q", p.Questions)
			}
		})
	}
}

func TestInstallRefusals(t *testing.T) {
	l := mustLayout(LinuxSystem)
	for _, tc := range []struct {
		name  string
		setup func(h *fakeHost)
		want  string
	}{
		{"another unit", func(h *fakeHost) { h.files[l.Unit] = []byte("[Service]\nExecStart=/bin/sh\n") },
			"differs from the file"},
		{"another program", func(h *fakeHost) { h.files[l.Binary] = nil }, "is another program"},
		{"unsafe config", func(h *fakeHost) { h.files[l.Config] = nil; h.unsafe[l.Config] = true },
			"not safe to keep"},
		{"unsafe folder", func(h *fakeHost) { h.files[l.ConfigDir] = nil; h.unsafe[l.ConfigDir] = true },
			"not safe to keep"},
		{"unsafe key", func(h *fakeHost) { h.files[l.Key] = nil; h.unsafe[l.Key] = true }, "not safe to keep"},
		{"no systemctl", func(h *fakeHost) { h.tools["/usr/bin/systemctl"], h.tools["/bin/systemctl"] = true, true },
			"fake failure"},
		{"exists fails", func(h *fakeHost) { h.fail["Exists"] = errFake }, "cannot read"},
		{"read fails", func(h *fakeHost) { h.files[l.Unit] = nil; h.fail["ReadFile"] = errFake }, "cannot read"},
		{"compare fails", func(h *fakeHost) { h.files[l.Binary] = nil; h.fail["SameFile"] = errFake },
			"cannot compare"},
		{"user lookup fails", func(h *fakeHost) { h.fail["UserExists"] = errFake }, "cannot look up the user"},
		{"group lookup fails", func(h *fakeHost) { h.fail["GroupExists"] = errFake }, "cannot look up the group"},
		{"member lookup fails", func(h *fakeHost) { h.users[linuxUser] = true; h.fail["InGroup"] = errFake },
			"cannot read the groups"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newFake()
			tc.setup(h)
			_, err := Install(l, h, testOptions)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want %q", err, tc.want)
			}
		})
	}
}

func TestInstallQuestions(t *testing.T) {
	for _, tc := range []struct {
		name         string
		user, group  bool
		member       bool
		wantQuestion string
		wantRun      string
	}{
		{"both new", false, false, false, "create the system group mirror-operators and the system user mirror without login", "useradd"},
		{"user new", false, true, false, "create the system user mirror without login", "useradd"},
		{"group new", true, false, false, "create the system group mirror-operators", "usermod"},
		{"not a member", true, true, false, "", "usermod --append --groups mirror-operators mirror"},
		{"member", true, true, true, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newFake()
			h.users[linuxUser], h.groups[operators], h.members[linuxUser+" "+operators] = tc.user, tc.group,
				tc.member
			p, err := Install(mustLayout(LinuxSystem), h, testOptions)
			if err != nil {
				t.Fatal(err)
			}
			q := strings.Join(p.Questions, "|")
			if q != tc.wantQuestion {
				t.Errorf("questions %q, want %q", q, tc.wantQuestion)
			}
			if tc.wantRun != "" && !hasChange(p, tc.wantRun) {
				t.Errorf("no step %q", tc.wantRun)
			}
			if tc.wantRun == "" && (hasChange(p, "usermod") || hasChange(p, "useradd")) {
				t.Error("an account step for an account in place")
			}
		})
	}
}

func TestInstallDarwinAccounts(t *testing.T) {
	l := mustLayout(Darwin)
	h := newFake()
	h.users[darwinUser] = true
	if _, err := Install(l, h, testOptions); err == nil || !strings.Contains(err.Error(), "without the other") {
		t.Errorf("a user without its group: %v", err)
	}
	h = newFake()
	h.fail["FreeID"] = errFake
	if _, err := Install(l, h, testOptions); !errors.Is(err, errNoID) {
		t.Errorf("no free id: %v", err)
	}
	// The service account exists, the group of the operators does not: it gets the highest free id.
	h = newFake()
	h.users[darwinUser], h.groups[darwinUser] = true, true
	p, err := Install(l, h, testOptions)
	if err != nil {
		t.Fatal(err)
	}
	if !hasChange(p, "/Groups/mirror-operators PrimaryGroupID 400") || !hasChange(p, "dseditgroup") {
		t.Errorf("steps:\n%s", strings.Join(stepsOf(p), "\n"))
	}
	// A second run, also after a bootstrap that failed, removes the daemon from launchd and loads it again.
	h = installed(t, Darwin)
	if p, err = Install(l, h, testOptions); err != nil || !hasChange(p, "bootout system/mirror") ||
		!hasChange(p, "bootstrap system "+l.Unit) || hasChange(p, "kickstart") {
		t.Errorf("second run: %v\n%s", err, strings.Join(stepsOf(p), "\n"))
	}
}

func TestInstallWindowsServiceLookupFails(t *testing.T) {
	h := newFake()
	h.fail["ServiceConfig"] = errFake
	if _, err := Install(mustLayout(Windows), h, testOptions); !errors.Is(err, errFake) {
		t.Errorf("error %v", err)
	}
	if _, err := Uninstall(mustLayout(Windows), h, false, ""); !errors.Is(err, errFake) {
		t.Errorf("error %v", err)
	}
}

func TestInstallBrokenDefaults(t *testing.T) {
	for _, m := range []Mode{LinuxSystem, Windows} {
		_, err := Install(mustLayout(m), newFake(), Options{Executable: "/build/mirror", DefaultConfig: "version = 1\n"})
		if err == nil || !strings.Contains(err.Error(), "has no line") {
			t.Errorf("%s: error %v", m, err)
		}
	}
}

func TestUnknownMode(t *testing.T) {
	if _, err := Install(Layout{Mode: 9}, newFake(), testOptions); err == nil {
		t.Error("Install took mode 9")
	}
	if _, err := Uninstall(Layout{Mode: 9}, newFake(), false, ""); err == nil {
		t.Error("Uninstall took mode 9")
	}
	if Mode(9).String() != "unknown mode 9" {
		t.Error(Mode(9).String())
	}
}

func TestUninstallKeepsData(t *testing.T) {
	for _, m := range []Mode{LinuxSystem, LinuxUser, Darwin, Windows} {
		t.Run(m.String(), func(t *testing.T) {
			l := mustLayout(m)
			h := installed(t, m)
			p, err := Uninstall(l, h, false, "")
			if err != nil {
				t.Fatal(err)
			}
			if len(p.Questions) != 0 || len(p.Notes) != 1 || !strings.Contains(p.Notes[0], "--purge") {
				t.Errorf("questions %q, notes %q", p.Questions, p.Notes)
			}
			if err := p.Apply(h, &strings.Builder{}); err != nil {
				t.Fatal(err)
			}
			for _, keep := range []string{l.Key, l.BlobKey, l.Config, l.Data} {
				if _, ok := h.files[keep]; !ok {
					t.Errorf("%s removed without --purge", keep)
				}
			}
			for _, gone := range []string{l.Binary, l.Unit} {
				if _, ok := h.files[gone]; ok && gone != "" {
					t.Errorf("%s left", gone)
				}
			}
			noPurge(t, h.calls)
		})
	}
}

func TestUninstallPurge(t *testing.T) {
	for _, tc := range []struct {
		mode Mode
		want []string
	}{
		{LinuxSystem, []string{"disable --now mirror.service", "remove folder  /var/lib/mirror", "userdel mirror",
			"groupdel mirror-operators"}},
		{LinuxUser, []string{"--user disable --now", "remove folder  /srv/alice/.config/mirror"}},
		{Darwin, []string{"bootout system/mirror", "remove folder  /Library/Logs/mirror", "-delete /Users/_mirror",
			"-delete /Groups/mirror-operators"}},
		{Windows, []string{"stop service", "delete service", `remove folder  C:\ProgramData\mirror`,
			"localgroup mirror-operators /delete"}},
	} {
		t.Run(tc.mode.String(), func(t *testing.T) {
			l := mustLayout(tc.mode)
			h := installed(t, tc.mode)
			p, err := Uninstall(l, h, true, "")
			if err != nil {
				t.Fatal(err)
			}
			if len(p.Questions) != 1 {
				t.Errorf("questions %q", p.Questions)
			}
			for _, w := range tc.want {
				if !hasChange(p, w) {
					t.Errorf("no step %q in\n%s", w, strings.Join(stepsOf(p), "\n"))
				}
			}
			if err := p.Apply(h, &strings.Builder{}); err != nil {
				t.Fatal(err)
			}
			for _, gone := range []string{l.Key, l.Config, l.Data} {
				if _, ok := h.files[gone]; ok {
					t.Errorf("%s left after --purge", gone)
				}
			}
		})
	}
}

func TestUninstallNothingThere(t *testing.T) {
	for _, m := range []Mode{LinuxSystem, LinuxUser, Darwin, Windows} {
		p, err := Uninstall(mustLayout(m), newFake(), true, "")
		if err != nil {
			t.Fatal(err)
		}
		if p.Changes() || len(p.Questions) != 0 {
			t.Errorf("%s: changes on an empty machine:\n%s", m, strings.Join(stepsOf(p), "\n"))
		}
	}
}

func TestUninstallWindowsRunningProgram(t *testing.T) {
	l := mustLayout(Windows)
	h := installed(t, Windows)
	p, err := Uninstall(l, h, false, strings.ToUpper(l.Binary))
	if err != nil {
		t.Fatal(err)
	}
	if hasChange(p, "remove file    "+l.Binary) || !strings.Contains(planText(p), "this is the running program") {
		t.Errorf("plan:\n%s", planText(p))
	}
}

func planText(p Plan) string {
	var b strings.Builder
	p.Print(&b)
	return b.String()
}

func TestApplyStopsAtFirstError(t *testing.T) {
	p, err := Install(mustLayout(LinuxUser), newFake(), testOptions)
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{"MakeDir", "WriteFile", "CreateKey", "CopyBinary", "Run"} {
		h := newFake()
		h.fail[method] = errFake
		var out strings.Builder
		err := p.Apply(h, &out)
		if !errors.Is(err, errFake) {
			t.Errorf("%s: error %v", method, err)
		}
	}
	for _, tc := range []struct {
		mode   Mode
		purge  bool
		method string
	}{{Windows, false, "Service"}, {LinuxSystem, false, "Remove"}, {LinuxSystem, true, "RemoveAll"}} {
		h := installed(t, tc.mode)
		p, err := Uninstall(mustLayout(tc.mode), h, tc.purge, "")
		if err != nil {
			t.Fatal(err)
		}
		h.fail[tc.method] = errFake
		if err := p.Apply(h, &strings.Builder{}); !errors.Is(err, errFake) {
			t.Errorf("%s: error %v", tc.method, err)
		}
	}
	if err := (Plan{Steps: []Step{{Kind: 99}}}).Apply(newFake(), &strings.Builder{}); err == nil {
		t.Error("Apply ran an unknown step")
	}
}

func TestApplyAllowedExit(t *testing.T) {
	l := mustLayout(Darwin)
	h := installed(t, Darwin)
	p, err := Install(l, h, testOptions)
	if err != nil {
		t.Fatal(err)
	}
	// launchctl(1) names no code for a daemon that is not loaded; the bootstrap after the bootout decides.
	h.fail["Run "+launchctl+" bootout"] = &ExitError{Program: "launchctl", Code: 113}
	if err := p.Apply(h, &strings.Builder{}); err != nil {
		t.Errorf("a daemon that is not loaded stops the installation: %v", err)
	}
	h.fail["Run "+launchctl+" bootstrap"] = &ExitError{Program: "launchctl", Code: 5, Output: "Input/output error"}
	err = p.Apply(h, &strings.Builder{})
	if err == nil || !strings.Contains(err.Error(), "launchctl ended with exit code 5: Input/output error") {
		t.Errorf("error %v", err)
	}
	h.fail["Run "+launchctl+" bootout"] = errFake
	if err := p.Apply(h, &strings.Builder{}); !errors.Is(err, errFake) {
		t.Errorf("a launchctl that does not start: %v", err)
	}
}

// noPurge fails for a change that deletes data or an account.
func noPurge(t *testing.T, calls []string) {
	t.Helper()
	for _, c := range calls {
		if strings.Contains(c, "userdel") || strings.Contains(c, "-delete") || strings.Contains(c, "removeall") {
			t.Errorf("change %q without --purge", c)
		}
	}
}
