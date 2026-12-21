// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
)

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestBearerOrBasic(t *testing.T) {
	for name, c := range map[string]struct {
		in            []string
		want          string
		present, okay bool
	}{
		"none":            {nil, "", false, false},
		"bearer":          {[]string{"Bearer abc-._~+/=="}, "abc-._~+/==", true, true},
		"lower case":      {[]string{"bearer abc"}, "abc", true, true},
		"padding only":    {[]string{"Bearer =="}, "==", true, false},
		"bad character":   {[]string{"Bearer a!b"}, "a!b", true, false},
		"empty bearer":    {[]string{"Bearer "}, "", true, false},
		"no scheme":       {[]string{"abc"}, "", true, false},
		"other scheme":    {[]string{"Token abc"}, "", true, false},
		"two headers":     {[]string{"Bearer a", "Bearer b"}, "", true, false},
		"basic":           {[]string{"Basic " + b64("u:p:q")}, "p:q", true, true},
		"basic no colon":  {[]string{"Basic " + b64("up")}, "", true, false},
		"basic empty":     {[]string{"Basic " + b64("u:")}, "", true, false},
		"basic control":   {[]string{"Basic " + b64("u\x01:p")}, "", true, false},
		"basic delete":    {[]string{"Basic " + b64("u:p\x7f")}, "", true, false},
		"basic not b64":   {[]string{"Basic !!"}, "", true, false},
		"trailing spaces": {[]string{"Bearer abc  "}, "abc", true, true},
	} {
		got, present, ok := bearerOrBasic(c.in)
		if present != c.present || ok != c.okay || (ok && got != c.want) {
			t.Errorf("%s: %q %v %v", name, got, present, ok)
		}
	}
}

// FuzzBearerOrBasic reads any header without a panic. A bearer token it accepts is token68 (RFC 9110, section
// 11.2), so it has no space; a Basic password it accepts is the text after the first colon of the decoded
// credentials, may hold spaces, and has no control character.
func FuzzBearerOrBasic(f *testing.F) {
	for _, s := range []string{"Bearer abc", "Basic " + b64("u:p"), "bearer  x==", "Basic", "Bearer a b",
		"Basic " + b64("u:a b:c"), "Basic " + b64("u:\x01")} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, h string) {
		tok, present, ok := bearerOrBasic([]string{h})
		if !present {
			t.Fatalf("%q is not present", h)
		}
		if !ok {
			return
		}
		scheme, cred, _ := strings.Cut(h, " ")
		cred = strings.Trim(cred, " ")
		control := strings.ContainsFunc(tok, func(r rune) bool { return r < 0x20 || r == 0x7f })
		switch {
		case strings.EqualFold(scheme, "Bearer"):
			if tok != cred || !isToken68(tok) || strings.ContainsAny(tok, " \t") || control {
				t.Errorf("%q gave the bearer token %q", h, tok)
			}
		case strings.EqualFold(scheme, "Basic"):
			raw, err := base64.StdEncoding.DecodeString(cred)
			_, pass, _ := strings.Cut(string(raw), ":")
			if err != nil || tok == "" || tok != pass || control {
				t.Errorf("%q gave the password %q", h, tok)
			}
		default:
			t.Errorf("%q is accepted with the scheme %q", h, scheme)
		}
	})
}

func TestHasSessionCookie(t *testing.T) {
	for _, n := range sessionCookies {
		if !hasSessionCookie([]string{"a", n}) {
			t.Errorf("%s is not seen", n)
		}
	}
	if hasSessionCookie([]string{"mirror_other", "__Host-mirror"}) {
		t.Error("another cookie counts as a session")
	}
}

func TestProblems(t *testing.T) {
	codes := ProblemCodes()
	if len(codes) != 34 {
		t.Errorf("%d codes, want the 34 of docs/concepts/08-api.md", len(codes))
	}
	for _, c := range codes {
		p := NewProblem(c, "d")
		if p.Status() < 400 || p.Title() == "" || !strings.HasSuffix(p.Type(), "#"+c) || p.Error() != c+": d" {
			t.Errorf("%s: %d %q %q", c, p.Status(), p.Title(), p.Type())
		}
	}
	unknown := NewProblem("made-up", "d")
	if unknown.Status() != http.StatusInternalServerError || unknown.Title() == "" ||
		!strings.HasSuffix(unknown.Type(), "#internal") {
		t.Errorf("an unknown code: %d %q %q", unknown.Status(), unknown.Title(), unknown.Type())
	}
	p := &Problem{Code: ProblemInvalidRequest}
	for i := range 150 {
		p.Errors = append(p.Errors, FieldError{Pointer: fmt.Sprint(i)})
	}
	if len(p.FieldErrors()) != 100 {
		t.Errorf("%d field errors, want 100", len(p.FieldErrors()))
	}
	for name, c := range map[string]struct {
		err  error
		want string
	}{
		"problem":      {fmt.Errorf("wrapped: %w", NewProblem(ProblemNotFound, "x")), ProblemNotFound},
		"unknown code": {unknown, ProblemInternal},
		"deadline":     {context.DeadlineExceeded, ProblemUnavailable},
		"other":        {errors.New("x"), ProblemInternal},
	} {
		if got := AsProblem(c.err).Code; got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

// TestWebAdminPortOnly: a person logged in on the user port gets only what the user port offers, so an admin there
// changes no account, no break-glass secret, no machine token, and no token of another owner.
func TestWebAdminPortOnly(t *testing.T) {
	webs, ctx, alice := webChanges(t)
	w, u := webs[auth.AdminPort], webs[auth.UserPort]
	who, _ := w.Caller(ctx)
	bob, err := w.AddUser(ctx, who, NewUser{Name: "bob", Role: "admin", Password: "a long password for bob"})
	if err != nil {
		t.Fatal(err)
	}
	machine, err := w.CreateToken(ctx, who, TokenRequest{Kind: "pull", Name: "ci", Machine: true})
	if err != nil {
		t.Fatal(err)
	}
	own, err := w.CreateToken(ctx, who, TokenRequest{Kind: "pull", Name: "laptop"})
	if err != nil {
		t.Fatal(err)
	}
	userCtx := session(alice, auth.UserPort)
	user, _ := u.Caller(userCtx)
	bobCtx := session(auth.Person{ID: bob, Name: "bob", Role: auth.Admin}, auth.UserPort)
	other, _ := u.Caller(bobCtx)
	for name, err := range map[string]error{
		"add":      func() error { _, err := u.AddUser(userCtx, user, NewUser{Name: "carol"}); return err }(),
		"role":     u.SetUserRole(userCtx, user, bob, "reader"),
		"disable":  u.SetUserDisabled(userCtx, user, bob, true),
		"password": u.SetOneTimePassword(userCtx, user, bob, "another long password"),
		"sessions": func() error { _, err := u.EndUserSessions(userCtx, user, bob); return err }(),
		"secret":   func() error { _, err := u.NewBreakGlass(userCtx, user, false); return err }(),
		"machine": func() error {
			_, err := u.CreateToken(userCtx, user, TokenRequest{Kind: "pull", Name: "x", Machine: true})
			return err
		}(),
		"rotate a machine token": func() error { _, err := u.RotateToken(userCtx, user, machine.ID); return err }(),
		"revoke a machine token": u.RevokeToken(userCtx, user, machine.ID),
		"rotate another's token": func() error { _, err := u.RotateToken(bobCtx, other, own.ID); return err }(),
		"revoke another's token": u.RevokeToken(bobCtx, other, own.ID),
	} {
		if codeOf(err) != ProblemForbidden {
			t.Errorf("%s on the user port: %v", name, err)
		}
	}
	if err := u.RevokeToken(userCtx, user, own.ID); err != nil {
		t.Errorf("the own token on the user port: %v", err)
	}
}

// TestWebAddUserNeedsUsersWrite: a person without users.write learns nothing about the names that exist.
func TestWebAddUserNeedsUsersWrite(t *testing.T) {
	webs, _, _ := webChanges(t)
	w := webs[auth.AdminPort]
	ctx := session(auth.Person{ID: 7, Name: "sam", Role: auth.SecurityAdmin}, auth.AdminPort)
	sam, _ := w.Caller(ctx)
	for _, name := range []string{"alice", "nobody"} {
		_, err := w.AddUser(ctx, sam, NewUser{Name: name, Role: "reader", Password: "a long password for x"})
		if codeOf(err) != ProblemForbidden {
			t.Errorf("a security admin adds %s: %v", name, err)
		}
	}
}

// TestStatusLimitOfAPerson: the rate limit of the status names a token or a login, since a person of a web UI
// session counts as well.
func TestStatusLimitOfAPerson(t *testing.T) {
	webs, ctx, _ := webChanges(t)
	w := webs[auth.AdminPort]
	who, _ := w.Caller(ctx)
	var err error
	for range 13 {
		if _, err = w.api.Status(ctx, who); err != nil {
			break
		}
	}
	if codeOf(err) != ProblemRateLimited || !strings.Contains(err.Error(), "token or login") {
		t.Errorf("the 13th status: %v", err)
	}
}

// TestHostCaller: the operator of the host passes the check of the caller and its entries name local:<name> on the
// port local, with the notes of the call first; any other actor gives a caller that is refused.
func TestHostCaller(t *testing.T) {
	x := newAPITest(t, false, nil)
	notes := []audit.Note{{Name: "uid", Value: "1000"}, {Name: "pid", Value: "7"}}
	who := HostCaller(auth.LocalActor("ops"), audit.Local("ops", "1000"), notes)
	if err := x.api.Require(who, "quarantine.write"); err != nil {
		t.Errorf("Require: %v", err)
	}
	ev := x.api.stamped(addrCtx("192.0.2.1"), who, audit.Event{Kind: audit.QuarantineDelete,
		Notes: []audit.Note{{Name: "cause", Value: "malware"}}})
	if ev.Actor.String() != "local:ops" || ev.Port != audit.LocalSocket || ev.Address.IsValid() ||
		len(ev.Notes) != 3 || ev.Notes[0].Name != "uid" || ev.Notes[2].Name != "cause" {
		t.Errorf("stamped = %+v", ev)
	}
	for _, scopes := range [][]string{nil, {"users.read"}, {"users.read", "audit.read"}} {
		if codeOf(x.api.Require(who, scopes...)) != ProblemForbidden {
			t.Errorf("the operator of the host passes %v", scopes)
		}
	}
	if x.api.Require(who, "users.read", "quarantine.read") != nil || who.AuditActor().String() != "local:ops" ||
		who.key() != "local:ops" {
		t.Error("a host scope among others, the actor, or the key")
	}
	if _, err := x.api.Me(context.Background(), who); codeOf(err) != ProblemForbidden {
		t.Errorf("Me: %v", err)
	}
	checkHostReadAudit(t, x, who)
	other := HostCaller(auth.SystemActor(auth.Origin{}), audit.Local("ops", "1000"), notes)
	if codeOf(x.api.Require(other, "quarantine.read")) != ProblemForbidden {
		t.Error("a caller of another actor passes")
	}
}

// checkHostReadAudit checks that the entry of a read of the operator of the host names local:<name> on the port
// local, with its notes.
func checkHostReadAudit(t *testing.T, x *apiTest, who APICaller) {
	t.Helper()
	ctx := context.Background()
	if err := x.api.AppendReadAudit(ctx, who, audit.Event{Kind: audit.QuarantineDownload,
		Notes: []audit.Note{{Name: "sha256", Value: strings.Repeat("e", 64)}}}); err != nil {
		t.Fatal(err)
	}
	page, err := x.api.log.Query(ctx, audit.Filter{Kind: audit.QuarantineDownload}, audit.Cursor{}, 0)
	if err != nil || len(page.Entries) != 1 || page.Entries[0].Actor != "local:ops" || page.Entries[0].Port != "local" ||
		!strings.Contains(string(page.Entries[0].Details), `"uid"`) {
		t.Errorf("entries %+v, %v", page.Entries, err)
	}
}
