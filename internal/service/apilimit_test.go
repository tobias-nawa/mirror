// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/auth"
)

func TestRetrySeconds(t *testing.T) {
	for d, want := range map[time.Duration]int{
		0:                       1,
		-time.Second:            1,
		1200 * time.Millisecond: 2,
		5 * time.Minute:         300,
		math.MaxInt64:           math.MaxInt32,
	} {
		if got := retrySeconds(d); got != want {
			t.Errorf("%v: %d, want %d", d, got, want)
		}
	}
}

func TestRateLimiter(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	l := newRateLimiter(2, 4)
	if l.take("a", 4, now) != 0 {
		t.Fatal("the burst is not there")
	}
	if got := l.take("a", 1, now); got != 1 {
		t.Errorf("empty: %d, want 1", got)
	}
	if got := l.take("a", 4, now); got != 2 {
		t.Errorf("four requests at 2/s: %d, want 2", got)
	}
	if l.take("b", 1, now) != 0 {
		t.Error("another key shares the bucket")
	}
	if l.take("a", 1, now.Add(500*time.Millisecond)) != 0 {
		t.Error("no refill after half a second")
	}
	// A clock that goes back refills nothing.
	if l.take("a", 1, now) == 0 {
		t.Error("a clock that goes back refilled the bucket")
	}
}

func TestRateLimiterFullTable(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	l := newRateLimiter(1, 2)
	for i := range maxBuckets {
		l.m[strconv.Itoa(i)] = &bucket{tokens: 0, last: now}
	}
	if l.take("new", 1, now) == 0 {
		t.Error("a full table let a new key through")
	}
	// Two seconds later every bucket is full again and pruned.
	if l.take("new", 1, now.Add(2*time.Second)) != 0 || len(l.m) != 1 {
		t.Errorf("after the refill: %d buckets", len(l.m))
	}
}

func TestGate(t *testing.T) {
	g := newGate(2)
	if !g.enter("a") || !g.enter("a") || g.enter("a") || !g.enter("b") {
		t.Fatal("the gate does not count per key")
	}
	g.leave("a")
	if !g.enter("a") {
		t.Error("leave did not free a place")
	}
	g.leave("a")
	g.leave("a")
	g.leave("b")
	if len(g.m) != 0 {
		t.Errorf("entries left: %v", g.m)
	}
}

func TestLockKey(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.7":           "192.0.2.7/32",
		"::ffff:192.0.2.7":    "192.0.2.7/32",
		"2001:db8:1:2:3::4":   "2001:db8:1:2::/64",
		"fe80::1%eth0":        "fe80::/64",
		"2001:db8:1:2:ffff::": "2001:db8:1:2::/64",
	} {
		if got := lockKey(netip.MustParseAddr(in)).String(); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
	if lockKey(netip.Addr{}).IsValid() {
		t.Error("no address has a key")
	}
}

func TestLockoutWindow(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	l := newLockout()
	a := netip.MustParseAddr("192.0.2.1")
	for i := range failLimit - 1 {
		l.fail(a, now.Add(time.Duration(i)*time.Second))
	}
	if l.locked(a, now) != 0 {
		t.Fatal("locked before 10 failures")
	}
	// The window of a minute ended: the count starts again.
	l.fail(a, now.Add(failWindow))
	if l.locked(a, now.Add(failWindow)) != 0 {
		t.Fatal("failures of an old window counted")
	}
	for range failLimit - 1 {
		l.fail(a, now.Add(failWindow))
	}
	if got := l.locked(a, now.Add(failWindow)); got != 300 {
		t.Errorf("locked for %d s, want 300", got)
	}
	if l.locked(a, now.Add(failWindow+lockTime)) != 0 {
		t.Error("still locked after 5 minutes")
	}
	if l.locked(netip.MustParseAddr("192.0.2.2"), now) != 0 {
		t.Error("another address is locked")
	}
}

// TestLockoutTable keeps at most 10,000 addresses and drops the one that failed longest ago.
// TestLockoutTable: a full table drops an address that is not locked first, so a flood of single failures from
// many addresses does not free a locked one; it drops a lock only when it has ended or every entry is locked.
func TestLockoutTable(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	l := newLockout()
	first := netip.MustParseAddr("198.18.0.0")
	for range failLimit {
		l.fail(first, now)
	}
	addr := first
	for range 2 * maxLockEntries {
		addr = addr.Next()
		l.fail(addr, now)
	}
	if len(l.m) != maxLockEntries || l.open.Len()+l.held.Len() != maxLockEntries {
		t.Fatalf("%d entries", len(l.m))
	}
	if l.locked(first, now) == 0 {
		t.Fatal("a flood of single failures freed the locked address")
	}
	if _, ok := l.m[lockKey(first.Next())]; ok {
		t.Error("the oldest open entry was kept")
	}
	// The last address of the flood is the newest open entry and stays.
	if _, ok := l.m[lockKey(addr)]; !ok {
		t.Error("the newest open entry was dropped")
	}
	// A lock that has ended goes before an open address.
	later := now.Add(lockTime)
	l.fail(addr.Next(), later)
	if _, ok := l.m[lockKey(first)]; ok {
		t.Error("the ended lock was kept")
	}
}

// TestLockoutAllLocked: when every entry is locked, the lock that ends first is dropped.
func TestLockoutAllLocked(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	l := newLockout()
	addr := netip.MustParseAddr("198.18.0.0")
	first := addr
	for i := range maxLockEntries + 1 {
		at := now.Add(time.Duration(i) * time.Microsecond)
		for range failLimit {
			l.fail(addr, at)
		}
		addr = addr.Next()
	}
	if len(l.m) != maxLockEntries || l.open.Len() != 0 {
		t.Fatalf("%d entries, %d open", len(l.m), l.open.Len())
	}
	if _, ok := l.m[lockKey(first)]; ok {
		t.Error("the lock that ends first was kept")
	}
	if l.locked(first.Next(), now) == 0 {
		t.Error("the second lock was dropped")
	}
}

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
