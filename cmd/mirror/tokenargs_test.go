// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/hostcall"
	"github.com/tobias-nawa/mirror/internal/safetext"
)

func onlyNpm(name string) bool { return name == "npmjs" }

func TestTokenRequest(t *testing.T) {
	t.Parallel()
	req, err := tokenRequest(hostcall.TokenCreateArgs{Kind: "api", Name: "siem", Scopes: []string{"audit.read"},
		Expires: "12h"}, onlyNpm)
	if err != nil || !req.Machine || req.Lifetime != 12*time.Hour || req.Scopes[0] != auth.AuditRead {
		t.Errorf("request %+v, %v", req, err)
	}
	many := make([]string, maxTokenMirrors+1)
	for _, c := range []struct {
		name string
		args hostcall.TokenCreateArgs
		want string
	}{
		{"scopes", hostcall.TokenCreateArgs{Scopes: make([]string, maxTokenScopes+1)}, "33 scopes"},
		{"mirrors", hostcall.TokenCreateArgs{Mirrors: many}, "101 mirrors"},
		{"long", hostcall.TokenCreateArgs{Name: strings.Repeat("a", maxTokenArg+1)}, "more than 256 bytes"},
		{"not UTF-8", hostcall.TokenCreateArgs{Kind: "\xff"}, "--kind: the value is not UTF-8"},
		{"mirror", hostcall.TokenCreateArgs{Mirrors: []string{"pypi"}}, `mirror "pypi" does not exist`},
	} {
		if _, err := tokenRequest(c.args, onlyNpm); err == nil || err.Code != hostcall.CodeInvalid ||
			!strings.Contains(err.Message, c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	for id, ok := range map[string]bool{"0123456789abcdef": true, "0123456789ABCDEF": false, "0123": false,
		"0123456789abcdeg": false, "": false} {
		if err := checkTokenID(id); (err == nil) != ok {
			t.Errorf("checkTokenID(%q) = %v", id, err)
		}
	}
}

func TestLocalActor(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		caller hostcall.Caller
		want   string
	}{
		{hostcall.Caller{Name: "ops", ID: "1000", IDKind: "uid", PID: 4}, "local:ops"},
		{hostcall.Caller{Name: "bad\nname", ID: "1000", IDKind: "uid", PID: 4}, "local:1000"},
		{hostcall.Caller{ID: "S-1-5-21-1", IDKind: "sid", PID: 4}, "local:S-1-5-21-1"},
	} {
		a, err := localActor(c.caller)
		notes := a.Origin().Notes
		if err != nil || a.Name() != c.want || notes[0].Name != c.caller.IDKind || notes[1].Value != "4" {
			t.Errorf("localActor(%+v) = %s %+v, %v", c.caller, a.Name(), notes, err)
		}
	}
	for _, c := range []hostcall.Caller{{Name: "ops"}, {ID: "1", IDKind: "gid"}} {
		if _, err := localActor(c); err == nil || err.Code != hostcall.CodeCallerUnknown {
			t.Errorf("localActor(%+v) = %v", c, err)
		}
	}
	ops := tokenOps{}
	for _, call := range []func() *hostcall.Error{
		func() *hostcall.Error {
			_, err := ops.CreateToken(context.Background(), hostcall.Caller{}, hostcall.TokenCreateArgs{})
			return err
		},
		func() *hostcall.Error {
			_, err := ops.RotateToken(context.Background(), hostcall.Caller{}, "")
			return err
		},
		func() *hostcall.Error {
			_, err := ops.RevokeToken(context.Background(), hostcall.Caller{}, "")
			return err
		},
		func() *hostcall.Error { _, err := ops.ListTokens(context.Background(), hostcall.Caller{}); return err },
	} {
		if err := call(); err == nil || err.Code != hostcall.CodeCallerUnknown {
			t.Errorf("a call without an account: %v", err)
		}
	}
}

func TestRefusal(t *testing.T) {
	t.Parallel()
	var log bytes.Buffer
	ops := tokenOps{log: slog.New(slog.NewTextHandler(&log, nil))}
	secret := "the name ci-" + "x"
	for err, want := range map[error]string{
		context.Canceled:         "canceled",
		context.DeadlineExceeded: "time limit",
		auth.ErrUnavailable:      "database unavailable",
		errors.New(secret):       "database or audit log",
	} {
		log.Reset()
		if e := ops.refusal(hostcall.CallTokenCreate, err); e.Code != hostcall.CodeInternal ||
			!strings.Contains(log.String(), "cause=\""+want+"\"") && !strings.Contains(log.String(), "cause="+want) {
			t.Errorf("refusal(%v) = %v, log %q", err, e, log.String())
		}
		if strings.Contains(log.String(), secret) {
			t.Errorf("the log holds the text of the error: %q", log.String())
		}
	}
	if e := ops.refusal(hostcall.CallTokenCreate, auth.ErrForbidden); e.Code != hostcall.CodeInvalid {
		t.Errorf("forbidden: %v", e)
	}
}

// FuzzTokenArgs feeds the arguments of token.create, as a client sends them, through the decoder and the checks.
// Whatever the input, a refusal is safe to print: valid UTF-8 without a control character, and never a value that
// holds a token.
func FuzzTokenArgs(f *testing.F) {
	for _, s := range []string{
		`{"kind":"pull","name":"ci","mirrors":["npmjs"],"expires":"90d"}`,
		`{"kind":"api","name":"siem","scopes":["audit.read","status.read"]}`,
		`{"kind":"pull","name":"` + fakeToken("pull") + `"}`,
		`{"kind":"pull","name":"x","expires":"0"}`,
		`{"kind":"pull","name":"x","mirrors":["\u001b[2J"]}`,
		`{"kind":"pull","name":"x","scopes":["MIRROR_API_\u200bx"]}`,
		`{"kind":1}`, `null`, `[]`, `{"id":"x"}`, ``,
	} {
		f.Add([]byte(s), "0123456789abcdef")
	}
	f.Fuzz(func(t *testing.T, raw []byte, id string) {
		checkMessage(t, checkTokenID(id), id)
		var args hostcall.TokenCreateArgs
		if err := hostcall.DecodeArgs(raw, &args); err != nil {
			checkMessage(t, err)
			return
		}
		req, err := tokenRequest(args, onlyNpm)
		checkMessage(t, err, append(append([]string{args.Kind, args.Name, args.Expires}, args.Scopes...),
			args.Mirrors...)...)
		if err == nil {
			checkRequest(t, args, req)
		}
	})
}

// checkMessage fails when the message of e is not safe to print or repeats one of values that holds a token.
func checkMessage(t *testing.T, e *hostcall.Error, values ...string) {
	t.Helper()
	if e == nil {
		return
	}
	if !utf8.ValidString(e.Message) || strings.ContainsFunc(e.Message, safetext.IsControl) {
		t.Fatalf("message %q is not safe to print", e.Message)
	}
	for _, v := range values {
		if errors.Is(safetext.Check(v, len(v)), safetext.ErrToken) && strings.Contains(e.Message, v) {
			t.Fatalf("message %q repeats a token", e.Message)
		}
	}
}

// checkRequest fails when a request that passed the checks is not a machine token on mirrors that exist.
func checkRequest(t *testing.T, args hostcall.TokenCreateArgs, req auth.TokenRequest) {
	t.Helper()
	if !req.Machine || req.Lifetime < 0 || args.Expires != "" && req.Lifetime == 0 {
		t.Fatalf("request %+v from %+v", req, args)
	}
	for _, m := range req.Mirrors {
		if !onlyNpm(m) {
			t.Fatalf("mirror %q passed", m)
		}
	}
}
