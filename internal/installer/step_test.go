// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package installer

import (
	"errors"
	"strings"
	"testing"
)

func TestStepString(t *testing.T) {
	for _, tc := range []struct {
		step Step
		want string
	}{
		{Step{Kind: MakeDir, Path: "/a", Mode: 0o700, Owner: "mirror", Group: "ops"},
			"create folder  /a, mode 0700, owner mirror:ops"},
		{Step{Kind: MakeDir, Path: "/a"}, "create folder  /a"},
		{Step{Kind: WriteFile, Path: "/f", Mode: 0o600}, "write file     /f, mode 0600, owner you"},
		{Step{Kind: CreateKey, Path: "/k", Mode: 0o600, Owner: "mirror"},
			"create key     /k, mode 0600, owner mirror, a new random key"},
		{Step{Kind: CopyBinary, Src: "/s", Path: "/d"}, "copy program   /s -> /d"},
		{Step{Kind: Run, Argv: []string{"/bin/x", "a b", "", `q"`}, Note: "why"},
			`run            /bin/x "a b" "" "q\""  (why)`},
		{Step{Kind: CreateService, Path: `C:\m.exe`, Service: &Service{Name: "mirror", Account: "acc",
			Args: []string{"serve"}}}, `create service mirror, account acc, start automatic: C:\m.exe serve`},
		{Step{Kind: StartService, Path: "mirror"}, "start service  mirror"},
		{Step{Kind: StopService, Path: "mirror"}, "stop service   mirror"},
		{Step{Kind: DeleteService, Path: "mirror"}, "delete service mirror"},
		{Step{Kind: Remove, Path: "/f", Keep: "not there"}, "keep: remove file    /f: not there"},
		{Step{Kind: RemoveAll, Path: "/d"}, "remove folder  /d and everything in it"},
		{Step{Kind: 42}, "unknown step 42"},
		{Step{Kind: MakeDir, Path: "D", ACL: &ACL{Owner: "A", Full: []string{"B"}}},
			"create folder  D, owner A, full control B, nothing inherited from the parent"},
	} {
		if got := tc.step.String(); got != tc.want {
			t.Errorf("got  %q\nwant %q", got, tc.want)
		}
	}
}

func TestPlanPrint(t *testing.T) {
	p := Plan{Mode: LinuxSystem, Title: "mirror install", Steps: []Step{
		{Kind: WriteFile, Path: "/u", Data: []byte("a\nb\n"), Show: true},
		{Kind: WriteFile, Path: "/v", Data: []byte("hidden\n"), Show: true, Keep: "exists"},
	}, Questions: []string{"create the user"}, Notes: []string{"next"}}
	got := planText(p)
	for _, w := range []string{"mirror install: Linux server", "      | a\n      | b\n", "Asks first: create the user.",
		"\nnext\n"} {
		if !strings.Contains(got, w) {
			t.Errorf("no %q in\n%s", w, got)
		}
	}
	if strings.Contains(got, "hidden") {
		t.Error("the content of a kept file was shown")
	}
	if !p.Changes() || (Plan{Steps: []Step{{Keep: "x"}}}).Changes() {
		t.Error("Changes")
	}
}

func TestACLSDDL(t *testing.T) {
	sid := func(name string) (string, error) {
		if name == "bad" {
			return "", errors.New("unknown account")
		}
		return "S-1-5-80-" + name, nil
	}
	got, err := ACL{Owner: accountAdmins, Full: []string{accountSystem, accountAdmins, "svc"}, Read: []string{"ops"},
		Inherit: true}.SDDL(sid)
	want := "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;S-1-5-80-svc)(A;;FR;;;S-1-5-80-ops)"
	if err != nil || got != want {
		t.Errorf("got %q %v\nwant %q", got, err, want)
	}
	for _, a := range []ACL{{Owner: "bad"}, {Owner: accountSystem, Full: []string{"bad"}}} {
		if _, err := a.SDDL(sid); err == nil {
			t.Errorf("%+v: no error", a)
		}
	}
}

func TestCheckSDDL(t *testing.T) {
	trusted := func(s string) bool { return s == "SY" || s == "BA" || s == "S-1-5-80-1" }
	for _, tc := range []struct {
		sddl string
		want string
	}{
		{"O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;FR;;;BU)(A;;0x1200a9;;;WD)", ""},
		{"O:S-1-5-80-1D:P(A;;FA;;;S-1-5-80-1)(D;;FA;;;BU)(A;;FRFX;;;AU)", ""},
		{"O:BUG:SYD:P(A;;FA;;;SY)", "belongs to BU"},
		{"G:SYD:P(A;;FA;;;SY)", "belongs to no account"},
		{"O:BAD:NO_ACCESS_CONTROL", "no access list"},
		{"O:BA", "no access list"},
		{"O:BAD:P(A;OICI;FA;;;SY)(A;CI;0x100004;;;BU)", "gives BU the rights 0x100004"},
		{"O:BAD:PAI(A;OICIIO;GA;;;CO)", "gives CO the rights GA"},
		{"O:BAD:P(A;;FW;;;BU)", "gives BU"},
		{"O:BAD:P(A;;F;;;BU)", "gives BU"},
		{"O:BAD:P(A;;0xzz;;;BU)", "gives BU"},
		{"O:BAD:P(A;;;;;BU)", "gives BU"},
		{"O:BAD:P(A;;FA)", "cannot read the access list entry"},
		{"O:S-1-5-80-\x1bD:P", "an account that cannot be shown"},
	} {
		err := CheckSDDL(tc.sddl, trusted)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", tc.sddl, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: error %v, want %q", tc.sddl, err, tc.want)
		}
	}
}

func FuzzCheckSDDL(f *testing.F) {
	for _, s := range []string{"O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;;FR;;;BU)", "O:BAD:NO_ACCESS_CONTROL", "D:(",
		"O:D:P(A;;0x1;;;S-1-1-0)S:AI"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		// Every descriptor that passes names no untrusted account with a right to change.
		if CheckSDDL(s, func(sid string) bool { return sid == "SY" }) == nil && strings.Contains(s, ";;;BU)") &&
			strings.Contains(s, "(A;;FA;;;BU)") && !strings.Contains(s, "NO_ACCESS_CONTROL") &&
			strings.Count(s, "D:") == 1 && strings.Count(s, "S:") == 0 && strings.HasPrefix(s, "O:SYD:") {
			t.Errorf("passed with full access for BU: %q", s)
		}
	})
}
