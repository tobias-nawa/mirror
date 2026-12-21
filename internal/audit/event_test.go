// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/tobias-nawa/mirror/internal/safetext"
)

func TestAppendRefuses(t *testing.T) {
	l := newLog(t)
	cases := []struct {
		name   string
		change func(*Event)
		want   string
	}{
		{"no time", func(e *Event) { e.Time = time.Time{} }, "no time"},
		{"unknown kind", func(e *Event) { e.Kind = "package.steal" }, "unknown kind"},
		{"no actor", func(e *Event) { e.Actor = Actor{} }, "no actor"},
		{"user 0", func(e *Event) { e.Actor = User(0) }, "no actor"},
		{"bad actor", func(e *Event) { e.Actor = Actor{text: "root:1"} }, "is not user:<id>"},
		{"unknown port", func(e *Event) { e.Port = "metrics" }, "unknown port"},
		{"address with a zone", func(e *Event) { e.Address = netip.MustParseAddr("fe80::1%eth0") }, "zone"},
		{"client that is not the address", func(e *Event) { e.Actor = Client(netip.MustParseAddr("192.0.2.1")) },
			"differs from the address"},
		{"long package", func(e *Event) { e.Package = strings.Repeat("a", maxName+1) }, "the package has 1025 bytes"},
		{"long mirror", func(e *Event) { e.Mirror = strings.Repeat("m", maxMirror+1) }, "the mirror has"},
		{"long reason", func(e *Event) { e.Reason = strings.Repeat("r", maxReason+1) }, "the reason has"},
		{"new line in a version", func(e *Event) { e.Version = "1.0\n2.0" }, "control character"},
		{"escape in a file", func(e *Event) { e.File = "a\x1b[2Jb.tgz" }, "control character"},
		{"direction mark in a package", func(e *Event) { e.Package = "a" + string(rune(0x202e)) + "b" },
			"control character"},
		{"zero-width space in a package", func(e *Event) { e.Package = "vi" + string(rune(0x200b)) + "te" },
			"control character"},
		{"right-to-left mark in a file", func(e *Event) { e.File = "a" + string(rune(0x200f)) + "b" },
			"control character"},
		{"left-to-right mark in a version", func(e *Event) { e.Version = "1" + string(rune(0x200e)) },
			"control character"},
		{"Arabic letter mark in a reason", func(e *Event) { e.Reason = "a" + string(rune(0x061c)) + "b" },
			"control character"},
		{"byte order mark in a mirror", func(e *Event) { e.Mirror = string(rune(0xfeff)) + "npm-main" },
			"control character"},
		{"not UTF-8", func(e *Event) { e.Package = "a\xffb" }, "not UTF-8"},
		{"code in upper case", func(e *Event) { e.Code = "OK" }, "not a reason code"},
		{"long code", func(e *Event) { e.WouldBlock = strings.Repeat("c", maxCode+1) }, "the code of dry run has"},
		{"serve without a file", func(e *Event) { e.File = "" }, "needs a version, a file, and a code"},
		{"block without a package", func(e *Event) { e.Kind, e.Package = PackageBlock, "" }, "needs a mirror"},
		{"long change", func(e *Event) {
			e.Changes = []Change{{Key: "k", New: strings.Repeat("x", MaxDetails)}}
		}, "at most 16384"},
		{"change key with a new line", func(e *Event) { e.Changes = []Change{{Key: "a\nb"}} }, "key of a change"},
		{"note with a control character", func(e *Event) { e.Notes = []Note{{Name: "n", Value: "\x00"}} },
			"the note n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := serve(0)
			c.change(&e)
			_, err := record(l, e)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Append: %v, want %q", err, c.want)
			}
		})
	}
	if p, err := l.Query(context.Background(), Filter{}, Cursor{}, 0); err != nil || len(p.Entries) != 0 {
		t.Errorf("a refused event was written: %+v, %v", p, err)
	}
}

// TestNoSecretInTheLog feeds a token to every field that takes text. No row may hold it: the event is refused, or
// the change marked secret is stored as (secret).
func TestNoSecretInTheLog(t *testing.T) {
	l := newLog(t)
	secret := strings.Repeat("Zm9v", 11)
	token := "mirror_" + "api_t42_" + secret
	cases := map[string]func(*Event){
		"reason":           func(e *Event) { e.Reason = "rotated " + token },
		"package":          func(e *Event) { e.Package = token },
		"version":          func(e *Event) { e.Version = token },
		"file":             func(e *Event) { e.File = token },
		"mirror":           func(e *Event) { e.Mirror = token },
		"actor":            func(e *Event) { e.Actor = Token(token) },
		"operator":         func(e *Event) { e.Actor = Local("", token) },
		"change value":     func(e *Event) { e.Changes = []Change{{Key: "k", New: token}} },
		"change key":       func(e *Event) { e.Changes = []Change{{Key: token}} },
		"note":             func(e *Event) { e.Notes = []Note{{Name: "token", Value: token}} },
		"upper case token": func(e *Event) { e.Reason = strings.ToUpper(token) },
		"pull token":       func(e *Event) { e.Reason = "mirror_" + "pull_t1_" + secret },
		"zero-width split": func(e *Event) { e.Reason = "mirror" + string(rune(0x200b)) + "_pull_t1_" + secret },
		"control split":    func(e *Event) { e.Package = "mirror_" + "\x00api_t1_" + secret },
	}
	for name, change := range cases {
		e := serve(0)
		change(&e)
		_, err := record(l, e)
		if !errors.Is(err, ErrSecret) || strings.Contains(err.Error(), secret) {
			t.Errorf("%s: Append: %v, want %v without the secret", name, err, ErrSecret)
		}
	}
	e := Event{Time: start, Kind: SettingChange, Actor: Local("ops", "1000"), Port: LocalSocket,
		Changes: []Change{
			{Key: "mirrors.npm-internal.upstream_secret", Old: "", New: token, Secret: true},
			{Key: "oidc.client_secret", Old: secret, New: secret + "2", Secret: true},
		}}
	got := mustRecord(t, l, e)[0]
	want := `{"changes":[{"key":"mirrors.npm-internal.upstream_secret","old":"","new":"(secret)","secret":true},` +
		`{"key":"oidc.client_secret","old":"(secret)","new":"(secret)","secret":true}]}`
	if string(got.Details) != want {
		t.Errorf("details %s, want %s", got.Details, want)
	}
	var out bytes.Buffer
	if n, err := l.Export(context.Background(), Filter{}, &out); err != nil || n != 1 {
		t.Fatalf("Export: %d, %v", n, err)
	}
	if strings.Contains(out.String(), secret) {
		t.Errorf("the export holds the secret: %s", out.String())
	}
}

// FuzzEventText feeds text from an upstream or a person to the checks and the details. An accepted event has valid
// JSON details within MaxDetails and no field with a control character or a token.
func FuzzEventText(f *testing.F) {
	f.Add("left-pad", "1.3.0", "left-pad-1.3.0.tgz", "fix", "3d")
	f.Add("a\nb", "1.0\r\n", "x\x1b[2J", "mirror_api_x", "\xff")
	f.Add(string(rune(0x202e))+"gpj.exe", "1", "f", "MIRROR_PULL_1", "")
	f.Fuzz(func(t *testing.T, pkg, version, file, reason, value string) {
		e := Event{Time: start, Kind: PackageServe, Actor: Token("t1"), Port: RepositoryPort, Mirror: "m",
			Package: pkg, Version: version, File: file, Code: "ok", Reason: reason,
			Changes: []Change{{Key: "k", Old: value, New: reason}}, Notes: []Note{{Name: "n", Value: value}}}
		err := e.check()
		if err != nil {
			return
		}
		d, err := e.encodeDetails()
		if err != nil {
			return
		}
		if !json.Valid(d) || len(d) > MaxDetails {
			t.Fatalf("details %q", d)
		}
		for _, s := range []string{pkg, version, file, reason, value} {
			lower := strings.ToLower(s)
			if !utf8.ValidString(s) || strings.ContainsFunc(s, safetext.IsControl) || strings.Contains(lower, "mirror_api_") ||
				strings.Contains(lower, "mirror_pull_") {
				t.Fatalf("accepted %q", s)
			}
		}
	})
}

// TestFailedLoginHidesThePassword is the pattern for the login code: a failed login records the user name that was
// tried and that a password was given, as a note marked secret. The password is in no row and in no export.
func TestFailedLoginHidesThePassword(t *testing.T) {
	l := newLog(t)
	password := "correct horse battery staple"
	addr := netip.MustParseAddr("192.0.2.15")
	e := Event{Time: start, Kind: LoginFail, Actor: Client(addr), Port: AdminPort, Address: addr,
		Code: "wrong-password", Notes: []Note{{Name: "user", Value: "alice"},
			{Name: "password", Value: password, Secret: true}, {Name: "otp", Value: "", Secret: true}},
		Changes: []Change{{Key: "auth.break_glass.secret", Old: password, New: password, Secret: true}}}
	got := mustRecord(t, l, e)[0]
	want := `{"changes":[{"key":"auth.break_glass.secret","old":"(secret)","new":"(secret)","secret":true}],` +
		`"notes":[{"name":"user","value":"alice"},{"name":"password","value":"(secret)","secret":true},` +
		`{"name":"otp","value":"","secret":true}]}`
	if string(got.Details) != want {
		t.Errorf("details %s, want %s", got.Details, want)
	}
	var out bytes.Buffer
	if _, err := l.Export(context.Background(), Filter{Kind: LoginFail}, &out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "horse") || !strings.Contains(out.String(), `"(secret)"`) {
		t.Errorf("the export of a failed login: %s", out.String())
	}
	p, err := l.Query(context.Background(), Filter{Kind: LoginFail}, Cursor{}, 0)
	if err != nil || len(p.Entries) != 1 || bytes.Contains(p.Entries[0].Details, []byte("horse")) {
		t.Errorf("Query of a failed login: %+v, %v", p, err)
	}
}

func TestCheckField(t *testing.T) {
	for _, c := range []struct {
		name, s string
		ok      bool
	}{
		{"package", "left-pad", true},
		{"package", strings.Repeat("p", maxName+1), false},
		{"version", strings.Repeat("1", maxVersion+1), false},
		{"reason", "incident 7", true},
		{"reason", "see mirror_api_0123", false},
		{"reason", "a\nb", false},
		{"owner", "team-web", true},
		{"owner", strings.Repeat("o", maxReason+1), false},
		{"file", "x", false},
	} {
		if err := CheckField(c.name, c.s); (err == nil) != c.ok || err != nil && strings.Contains(err.Error(), c.s) {
			t.Errorf("%s %.20q: %v", c.name, c.s, err)
		}
	}
}

// TestQuarantineKindsNeedNoMirror: a quarantined file belongs to no one mirror, so its download needs none, while
// the removal of a release names its mirror and package.
func TestQuarantineKindsNeedNoMirror(t *testing.T) {
	download := Event{Time: start, Kind: QuarantineDownload, Actor: Token("t1"), Port: AdminPort,
		Notes: []Note{{Name: "sha256", Value: strings.Repeat("a", 64)}}}
	if err := download.check(); err != nil {
		t.Errorf("a download without a mirror: %v", err)
	}
	remove := Event{Time: start, Kind: MalwareReleaseRemove, Actor: Token("t1"), Port: AdminPort}
	if err := remove.check(); err == nil {
		t.Error("the removal of a release without its mirror passed")
	}
}
