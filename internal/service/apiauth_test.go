// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/store"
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

// metricsEntries returns the login.fail entries of x, oldest first.
func metricsEntries(t *testing.T, x *apiTest) []store.AuditEntry {
	t.Helper()
	rows, err := x.st.AuditEntries(context.Background(), store.AuditFilter{Kind: string(audit.LoginFail)},
		store.AuditPage{Oldest: true, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestCheckMetrics(t *testing.T) {
	x := newAPITest(t, true, nil)
	good := issue(t, x.m, auth.TokenRequest{Kind: auth.APIToken, Name: "scrape",
		Scopes: []auth.Scope{auth.MetricsRead}, Port: auth.AdminPort})
	status := issue(t, x.m, auth.TokenRequest{Kind: auth.APIToken, Name: "status",
		Scopes: []auth.Scope{auth.StatusRead}, Port: auth.AdminPort})
	pull := issue(t, x.m, auth.TokenRequest{Kind: auth.PullToken, Name: "pull"})
	for name, c := range map[string]struct {
		cred Credentials
		want string
	}{
		"bearer":         {bearer("", good), ""},
		"basic":          {Credentials{Authorization: []string{"Basic " + b64("prometheus:"+good)}}, ""},
		"no header":      {Credentials{}, ProblemUnauthenticated},
		"unreadable":     {Credentials{Authorization: []string{"Digest x"}}, ProblemUnauthenticated},
		"wrong token":    {bearer("", "mirror_api_wrong"), ProblemUnauthenticated},
		"pull token":     {bearer("", pull), ProblemUnauthenticated},
		"no scope":       {bearer("", status), ProblemForbidden},
		"session cookie": {Credentials{Authorization: []string{"Bearer " + good}, Cookie: []string{"__Host-mirror_admin=x"}}, ProblemSessionOnAPI},
	} {
		release, err := x.api.CheckMetrics(addrCtx("192.0.2.1"), c.cred)
		if codeOf(err) != c.want || (err == nil) != (release != nil) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
		if release != nil {
			release()
		}
	}
	checkMetricsEntries(t, x, good)
}

// checkMetricsEntries checks the entries of the three failed credentials of TestCheckMetrics, and that a revoked
// token writes none.
func checkMetricsEntries(t *testing.T, x *apiTest, good string) {
	t.Helper()
	// The wrong token, the unreadable header, and the pull token failed: three entries of the shape of concept 12.
	rows := metricsEntries(t, x)
	if len(rows) != 3 {
		t.Fatalf("%d login.fail entries, want 3", len(rows))
	}
	r := rows[0]
	if r.Actor != "address:192.0.2.1" || r.Port != "" || r.Address != "192.0.2.1" ||
		string(r.Details) != `{"notes":[{"name":"port","value":"metrics"},{"name":"method","value":"token"},`+
			`{"name":"result","value":"failed"}]}` {
		t.Errorf("entry = %+v %s", r, r.Details)
	}
	if _, err := x.api.CheckMetrics(context.Background(), bearer("", good)); codeOf(err) != ProblemUnauthenticated {
		t.Errorf("without an address: %v", err)
	}
	ids, err := x.m.ListTokens(context.Background(), operator("root"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tk := range ids {
		if tk.Name == "scrape" {
			if err := x.m.RevokeToken(context.Background(), operator("root"), tk.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	// An ended token knew its secret: refused, and no failure is counted or written.
	if _, err := x.api.CheckMetrics(addrCtx("192.0.2.1"), bearer("", good)); codeOf(err) != ProblemUnauthenticated ||
		!strings.Contains(err.Error(), "revoked") || len(metricsEntries(t, x)) != 3 {
		t.Errorf("a revoked token: %v", err)
	}
}

func TestCheckMetricsLimits(t *testing.T) {
	x := newAPITest(t, true, nil)
	tok := issue(t, x.m, auth.TokenRequest{Kind: auth.APIToken, Name: "scrape",
		Scopes: []auth.Scope{auth.MetricsRead}, Port: auth.UserPort})
	ctx := addrCtx("192.0.2.1")
	first, err := x.api.CheckMetrics(ctx, bearer("", tok))
	if err != nil {
		t.Fatal(err)
	}
	second, err := x.api.CheckMetrics(ctx, bearer("", tok))
	if err != nil {
		t.Fatal(err)
	}
	var p *Problem
	if _, err := x.api.CheckMetrics(ctx, bearer("", tok)); !errors.As(err, &p) || p.Code != ProblemRateLimited ||
		p.RetryAfter != 1 {
		t.Errorf("third at once: %v", err)
	}
	first()
	second()
	// Two taken: the third, refused at once, takes nothing from the minute. Ten more fit, the eleventh does not.
	for i := range 10 {
		release, err := x.api.CheckMetrics(ctx, bearer("", tok))
		if err != nil {
			t.Fatalf("scrape %d: %v", i+3, err)
		}
		release()
	}
	if _, err := x.api.CheckMetrics(ctx, bearer("", tok)); !errors.As(err, &p) || p.Code != ProblemRateLimited ||
		p.RetryAfter < 1 || !strings.Contains(p.Detail, "12 times") {
		t.Errorf("thirteenth in a minute: %v", err)
	}
	x.clock = x.clock.Add(time.Minute)
	if release, err := x.api.CheckMetrics(ctx, bearer("", tok)); err != nil {
		t.Errorf("a minute later: %v", err)
	} else {
		release()
	}
}

// TestCheckMetricsLockout: ten failed credentials lock the address for 5 minutes, and a flood of refusals while
// it is locked writes one entry a minute, which counts the refusals it stands for.
func TestCheckMetricsLockout(t *testing.T) {
	x := newAPITest(t, true, nil)
	tok := issue(t, x.m, auth.TokenRequest{Kind: auth.APIToken, Name: "scrape",
		Scopes: []auth.Scope{auth.MetricsRead}, Port: auth.AdminPort})
	ctx := addrCtx("2001:db8::1")
	for range failLimit {
		if _, err := x.api.CheckMetrics(ctx, bearer("", "mirror_api_wrong")); codeOf(err) != ProblemUnauthenticated {
			t.Fatal(err)
		}
	}
	for range 50 {
		if _, err := x.api.CheckMetrics(addrCtx("2001:db8::2"), bearer("", tok)); codeOf(err) != ProblemRateLimited {
			t.Fatalf("locked: %v", err)
		}
	}
	// Before the minute is over the sweep writes nothing.
	x.clock = x.clock.Add(time.Minute - time.Second)
	x.api.SweepRefused(context.Background())
	x.clock = x.clock.Add(time.Second)
	if _, err := x.api.CheckMetrics(ctx, bearer("", tok)); codeOf(err) != ProblemRateLimited {
		t.Fatalf("locked after a minute: %v", err)
	}
	if _, err := x.api.CheckMetrics(ctx, bearer("", tok)); codeOf(err) != ProblemRateLimited {
		t.Fatalf("locked: %v", err)
	}
	// The flood stops: the sweep a minute later writes the one refusal that no entry carries, once.
	x.clock = x.clock.Add(time.Minute)
	x.api.SweepRefused(context.Background())
	x.api.SweepRefused(context.Background())
	checkLockedEntries(t, x, []string{"", `{"name":"refused","value":"50"}`, ""})
	x.clock = x.clock.Add(lockTime)
	if release, err := x.api.CheckMetrics(ctx, bearer("", tok)); err != nil {
		t.Errorf("after the lock: %v", err)
	} else {
		release()
	}
}

// TestSweepRefused: the refusals after the last entry of a flood reach the audit log with the sweep, under the
// address of the last refusal, and the sweep drops a client whose lock is long over.
func TestSweepRefused(t *testing.T) {
	x := newAPITest(t, true, nil)
	for range failLimit {
		_, _ = x.api.CheckMetrics(addrCtx("192.0.2.1"), bearer("", "mirror_api_wrong"))
	}
	for range 7 {
		_, _ = x.api.CheckMetrics(addrCtx("192.0.2.1"), bearer("", "mirror_api_wrong"))
	}
	x.clock = x.clock.Add(time.Minute)
	x.api.SweepRefused(context.Background())
	checkLockedEntries(t, x, []string{"", `{"name":"refused","value":"6"}`})
	if rows := metricsEntries(t, x); rows[len(rows)-1].Actor != "address:192.0.2.1" {
		t.Errorf("actor %s", rows[len(rows)-1].Actor)
	}
	x.clock = x.clock.Add(lockTime)
	x.api.SweepRefused(context.Background())
	if n := len(x.api.refused.m); n != 0 {
		t.Errorf("%d clients after the lock", n)
	}
}

// checkLockedEntries checks the entries after the failLimit failed ones: each has the result locked and the note
// refused of notes, or none where notes has "".
func checkLockedEntries(t *testing.T, x *apiTest, notes []string) {
	t.Helper()
	rows := metricsEntries(t, x)
	if len(rows) != failLimit+len(notes) {
		t.Fatalf("%d entries, want %d", len(rows), failLimit+len(notes))
	}
	for i, want := range notes {
		d := string(rows[failLimit+i].Details)
		if !strings.Contains(d, `{"name":"result","value":"locked"}`) || want == "" && strings.Contains(d, "refused") ||
			!strings.Contains(d, want) {
			t.Errorf("locked entry %d: %s, want %q", i+1, d, want)
		}
	}
}

func TestAuditThrottleFullTable(t *testing.T) {
	th := newAuditThrottle()
	now := time.Date(2026, 12, 18, 14, 5, 0, 0, time.UTC)
	for i := range maxLockEntries {
		addr := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		if ok, _ := th.take(addr, now); !ok {
			t.Fatalf("first refusal of %s", addr)
		}
	}
	other := netip.MustParseAddr("192.0.2.9")
	// The table is full of current clients: a new one writes, and is not tracked.
	for range 2 {
		if ok, n := th.take(other, now); !ok || n != 0 {
			t.Fatalf("new client in a full table: %v %d", ok, n)
		}
	}
	// After a lock all are old: the table drops them.
	if ok, _ := th.take(other, now.Add(lockTime)); !ok || len(th.m) != 1 {
		t.Errorf("after a lock: %v, %d clients", ok, len(th.m))
	}
}

func TestAuditRefusedWithoutDatabase(t *testing.T) {
	x := newAPITest(t, true, nil)
	tok := issue(t, x.m, auth.TokenRequest{Kind: auth.APIToken, Name: "scrape",
		Scopes: []auth.Scope{auth.MetricsRead}, Port: auth.AdminPort})
	ctx := addrCtx("192.0.2.1")
	for range failLimit {
		_, _ = x.api.CheckMetrics(ctx, bearer("", "mirror_api_wrong"))
	}
	if err := x.st.Close(); err != nil {
		t.Fatal(err)
	}
	// The entry cannot be written; the request is refused anyway.
	if _, err := x.api.CheckMetrics(ctx, bearer("", "mirror_api_wrong")); codeOf(err) != ProblemRateLimited {
		t.Errorf("locked without a database: %v", err)
	}
	if _, err := x.api.CheckMetrics(addrCtx("192.0.2.2"), bearer("", tok)); codeOf(err) != ProblemAuthUnavailable {
		t.Errorf("a check that fails: %v", err)
	}
}

// TestCheckMetricsInSetupMode: a node without a user answers a scrape, since the token comes from the host.
func TestCheckMetricsInSetupMode(t *testing.T) {
	x := newAPITest(t, false, nil)
	tok := issue(t, x.m, auth.TokenRequest{Kind: auth.APIToken, Name: "scrape",
		Scopes: []auth.Scope{auth.MetricsRead}, Port: auth.AdminPort})
	release, err := x.api.CheckMetrics(addrCtx("192.0.2.1"), bearer("", tok))
	if err != nil {
		t.Fatal(err)
	}
	release()
}
